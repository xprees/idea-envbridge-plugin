package cz.xprees.secrets.run

import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Which `.env` files the tool a Node.js launch runs loads by itself, worked out from its command line (pure; the npm and Node.js
 * patchers give the command, [EnvPatcher.dotenvCommand]). Used when *Layered .env files* is off, so references are resolved in
 * exactly the files the tool reads:
 *
 * | Tool | Mode | Files, lowest precedence first |
 * |---|---|---|
 * | Vite (`vite`, `vite dev` / `serve` → development, `vite build` / `preview` → production, `--mode x`) | the mode | `.env`, `.env.local`, `.env.[mode]`, `.env.[mode].local` |
 * | Next.js (`next dev` → development, `next build` / `start` → production; `NODE_ENV=test` → test) | NODE_ENV | `.env`, `.env.[mode]`, `.env.local` (not in test), `.env.[mode].local` |
 * | Nuxt (`nuxt` / `nuxi …`) | – | the `--dotenv <file>`, else `.env` |
 * | Create React App (`react-scripts start` → development, `build` → production, `test` → test) | NODE_ENV | as Next.js |
 * | dotenv-flow (`node -r dotenv-flow/config …`, or a `node` script of a package that depends on `dotenv-flow`) | `NODE_ENV` | `.env.defaults`, `.env`, `.env.local` (not in test), `.env.[NODE_ENV]`, `.env.[NODE_ENV].local` |
 * | Wrangler (`wrangler dev`, `wrangler pages dev`; `--env x` / `-e x`, else `CLOUDFLARE_ENV`) | the Cloudflare environment | `.env`, `.env.local`, `.env.[env]`, `.env.[env].local`, only while no `.dev.vars` / `.dev.vars.[env]` exists (then Wrangler reads that file alone, see `WranglerLaunch`) |
 *
 * `NODE_ENV` comes from the run configuration's variables or an assignment in the command (`NODE_ENV=test`, `cross-env
 * NODE_ENV=test`). An unrecognised command gives null: the caller keeps its default (`.env`, `.env.local`).
 */
object DotenvTools {
    enum class Tool(val displayName: String) {
        VITE("Vite"),
        NEXT("Next.js"),
        NUXT("Nuxt"),
        CREATE_REACT_APP("Create React App"),
        DOTENV_FLOW("dotenv-flow"),
        WRANGLER("Wrangler"),
    }

    /**
     * A recognised tool, its mode (null when it has none) and the files it loads, relative to its directory, lowest precedence
     * first. [config]: a configuration file named on the command line (Wrangler's `--config` / `-c`), as written.
     */
    data class Detected(val tool: Tool, val mode: String?, val files: List<String>, val config: String? = null)

    /** A command to analyse: [command] as a shell would run it and, for npm scripts, the package's `package.json` text. */
    data class Command(val command: String, val packageJson: String? = null)

    private val SAFE_MODE = Regex("""[A-Za-z0-9_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*""")
    private val ASSIGNMENT = Regex("""[A-Za-z_][A-Za-z0-9_]*=.*""")
    private val SEPARATORS = setOf("&&", "||", ";", "|", "&")

    /** Commands that run the next word as the program (`npx vite`, `cross-env NODE_ENV=test next build`). */
    private val RUNNERS = setOf("npx", "bunx", "cross-env", "cross-env-shell", "env", "dotenvx")
    private val PACKAGE_MANAGERS = setOf("npm", "pnpm", "yarn", "bun")

    /** Programs that run a JavaScript file given as the next word (their own options skipped). */
    private val NODES = setOf("node", "nodejs", "ts-node", "tsx", "nodemon", "bun", "deno")

    private val NODE_OPTIONS_WITH_VALUE = setOf("-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "--inspect-port", "-e", "--eval")

    /** What [command] (with the configuration's [env]) loads, or null when no tool is recognised. */
    fun detect(command: Command, env: Map<String, String> = emptyMap()): Detected? {
        val segments = segments(tokenize(command.command))
        for (segment in segments) detectSegment(segment, env, null)?.let { return it }
        // A node script of a package that uses dotenv-flow (require('dotenv-flow').config())
        if (command.packageJson != null && dependsOn(command.packageJson, "dotenv-flow")) {
            for (segment in segments) detectSegment(segment, env, Tool.DOTENV_FLOW)?.let { return it }
        }
        return null
    }

    /**
     * The command an npm / pnpm / Yarn / Bun configuration runs: the text of [script] in [packageJson], scripts it runs in turn
     * (`npm run x`, `pnpm x`, `yarn x`, `bun run x`) expanded, with [arguments] appended (those after `--` when there is one,
     * since npm keeps the ones before for itself; all of them otherwise). Null when the script isn't defined.
     */
    fun npmCommand(packageJson: String, script: String, arguments: String = ""): String? {
        val scripts = scripts(packageJson)
        val text = expand(scripts, script, 0) ?: return null
        val args = tokenize(arguments).let { tokens -> tokens.indexOf("--").takeIf { it >= 0 }?.let { tokens.drop(it + 1) } ?: tokens }
        return if (args.isEmpty()) text else text + " " + args.joinToString(" ") { quote(it) }
    }

    /** The scripts of a `package.json` (empty when it can't be read). */
    fun scripts(packageJson: String): Map<String, String> = runCatching {
        val scripts = JsonParser.parseString(packageJson).asJsonObject.getAsJsonObject("scripts") ?: return emptyMap()
        scripts.entrySet().filter { it.value.isJsonPrimitive }.associate { it.key to it.value.asString }
    }.getOrDefault(emptyMap())

    /** Whether [packageJson] lists [name] among its dependencies (any kind). */
    fun dependsOn(packageJson: String, name: String): Boolean = runCatching {
        val json = JsonParser.parseString(packageJson).asJsonObject
        listOf("dependencies", "devDependencies", "optionalDependencies").any { (json.get(it) as? JsonObject)?.has(name) == true }
    }.getOrDefault(false)

    private fun expand(scripts: Map<String, String>, name: String, depth: Int): String? {
        val text = scripts[name] ?: return null
        if (depth >= 3) return text
        val tokens = tokenize(text)
        // A script that only runs another script: `npm run dev:vite`, `pnpm dev:vite -- --mode x`, `yarn dev:vite`
        val single = segments(tokens).singleOrNull() ?: return text
        val manager = single.firstOrNull()?.let(::baseName)?.takeIf { it in PACKAGE_MANAGERS } ?: return text
        val rest = single.drop(1).let { if (it.firstOrNull() == "run" || it.firstOrNull() == "run-script") it.drop(1) else it }
        val target = rest.firstOrNull()?.takeIf { it in scripts && (manager != "npm" || single.getOrNull(1) in setOf("run", "run-script")) } ?: return text
        val nested = expand(scripts, target, depth + 1) ?: return text
        val args = rest.drop(1).let { if (it.firstOrNull() == "--") it.drop(1) else it }
        return if (args.isEmpty()) nested else nested + " " + args.joinToString(" ") { quote(it) }
    }

    private fun detectSegment(segment: List<String>, configured: Map<String, String>, fallback: Tool?): Detected? {
        val env = HashMap(configured)
        var i = 0
        var preload = false
        fun skipAssignments() {
            while (i < segment.size && ASSIGNMENT.matches(segment[i])) {
                env[segment[i].substringBefore('=')] = segment[i].substringAfter('=')
                i++
            }
        }
        skipAssignments()
        // Runners and package managers in front of the program: npx, cross-env, pnpm exec, yarn dlx, node …
        while (i < segment.size) {
            val word = baseName(segment[i])
            when {
                word in RUNNERS -> {
                    i++
                    while (i < segment.size && segment[i].startsWith("-")) i++
                    skipAssignments()
                }
                word in PACKAGE_MANAGERS && segment.getOrNull(i + 1) in setOf("exec", "dlx", "x") -> i += 2
                // pnpm vite, yarn next build: package managers run a package's binary by its name
                word in PACKAGE_MANAGERS && segment.getOrNull(i + 1)?.let(::toolOf) != null -> i++
                word in NODES -> {
                    i++
                    while (i < segment.size && segment[i].startsWith("-")) {
                        val option = segment[i]
                        val name = option.substringBefore('=')
                        val value = if ('=' in option) option.substringAfter('=') else segment.getOrNull(i + 1).takeIf { name in NODE_OPTIONS_WITH_VALUE }
                        if (name in setOf("-r", "--require", "--import") && value?.startsWith("dotenv-flow/config") == true) preload = true
                        i += if ('=' !in option && name in NODE_OPTIONS_WITH_VALUE) 2 else 1
                    }
                    // `node` alone runs nothing we know of
                    if (i >= segment.size) return null
                    if (preload || fallback == Tool.DOTENV_FLOW) {
                        if (toolOf(segment[i]) == null) return dotenvFlow(env)
                    }
                    break
                }
                else -> break
            }
        }
        if (i >= segment.size) return null
        val tool = toolOf(segment[i]) ?: return null
        val args = segment.drop(i + 1)
        val subcommand = args.firstOrNull()?.takeIf { !it.startsWith("-") }
        return when (tool) {
            Tool.VITE -> {
                val mode = option(args, "--mode", "-m") ?: when (subcommand) {
                    "build", "preview" -> "production"
                    else -> "development"
                }
                Detected(tool, mode, modeFiles(mode, localWithMode = false, skipLocal = false))
            }
            Tool.NEXT -> {
                val mode = if (env["NODE_ENV"] == "test") "test" else when (subcommand) {
                    null, "dev" -> "development"
                    "build", "start" -> "production"
                    else -> return null
                }
                Detected(tool, mode, modeFiles(mode, localWithMode = true, skipLocal = mode == "test"))
            }
            Tool.CREATE_REACT_APP -> {
                val mode = when (subcommand) {
                    "start" -> "development"
                    "build" -> "production"
                    "test" -> "test"
                    else -> return null
                }
                Detected(tool, mode, modeFiles(mode, localWithMode = true, skipLocal = mode == "test"))
            }
            Tool.NUXT -> Detected(tool, null, listOf(option(args, "--dotenv")?.takeIf { it.isNotBlank() } ?: ".env"))
            Tool.DOTENV_FLOW -> dotenvFlow(env)
            Tool.WRANGLER -> {
                // wrangler dev, wrangler pages dev: the local dev server, which reads .dev.vars / .env (other commands don't)
                val dev = subcommand == "dev" || (subcommand == "pages" && args.getOrNull(1) == "dev")
                if (!dev) return null
                val mode = (option(args, "--env", "-e") ?: env["CLOUDFLARE_ENV"])?.takeIf { SAFE_MODE.matches(it) }
                val files = listOfNotNull(".env", ".env.local", mode?.let { ".env.$it" }, mode?.let { ".env.$it.local" })
                Detected(tool, mode, files, option(args, "--config", "-c")?.takeIf { it.isNotBlank() })
            }
        }
    }

    private fun dotenvFlow(env: Map<String, String>): Detected {
        val mode = env["NODE_ENV"]?.takeIf { SAFE_MODE.matches(it) }
        val files = listOfNotNull(".env.defaults", ".env", ".env.local".takeIf { mode != "test" }, mode?.let { ".env.$it" }, mode?.let { ".env.$it.local" })
        return Detected(Tool.DOTENV_FLOW, mode, files)
    }

    /**
     * Vite and dotenv-flow: `.env` < `.env.local` < `.env.[mode]` < `.env.[mode].local`; Next.js and CRA ([localWithMode]):
     * `.env` < `.env.[mode]` < `.env.local` < `.env.[mode].local`, without `.env.local` in test ([skipLocal]).
     */
    private fun modeFiles(mode: String, localWithMode: Boolean, skipLocal: Boolean): List<String> {
        val safe = mode.takeIf { SAFE_MODE.matches(it) && it != "local" }
        val local = ".env.local".takeIf { !skipLocal }
        val own = safe?.let { ".env.$it" }
        val ownLocal = safe?.let { ".env.$it.local" }
        return if (localWithMode) listOfNotNull(".env", own, local, ownLocal) else listOfNotNull(".env", local, own, ownLocal)
    }

    /** The tool a word runs: its name (`vite`, `node_modules/.bin/next`, `vite.js`) or a path into its package (`node_modules/vite/bin/vite.js`). */
    private fun toolOf(word: String): Tool? {
        val normalized = word.replace('\\', '/')
        val packageName = Regex("""(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)/""").findAll(normalized).lastOrNull()?.groupValues?.get(1)
            ?.takeIf { it != ".bin" }
        val name = when (packageName) {
            null -> baseName(word)
            "@nuxt/cli" -> "nuxi"
            else -> packageName
        }
        return when (name) {
            "vite" -> Tool.VITE
            "next" -> Tool.NEXT
            "nuxt", "nuxi" -> Tool.NUXT
            "react-scripts" -> Tool.CREATE_REACT_APP
            "wrangler" -> Tool.WRANGLER
            else -> null
        }
    }

    /** `--mode x`, `--mode=x` or `-m x` among [args]. */
    private fun option(args: List<String>, vararg names: String): String? {
        for ((index, arg) in args.withIndex()) {
            for (name in names) {
                if (arg == name) return args.getOrNull(index + 1)
                if (name.startsWith("--") && arg.startsWith("$name=")) return arg.substringAfter('=')
            }
        }
        return null
    }

    private fun baseName(word: String): String =
        word.replace('\\', '/').substringAfterLast('/').removeSuffix(".cmd").removeSuffix(".js").removeSuffix(".cjs").removeSuffix(".mjs")

    private fun segments(tokens: List<String>): List<List<String>> {
        val result = mutableListOf<List<String>>()
        var current = mutableListOf<String>()
        for (token in tokens) {
            if (token in SEPARATORS) {
                if (current.isNotEmpty()) result += current
                current = mutableListOf()
            } else {
                current += token
            }
        }
        if (current.isNotEmpty()) result += current
        return result
    }

    /** Splits a command line into words like a POSIX shell (quotes and backslashes; `&&`, `;`, `|` as words of their own). */
    fun tokenize(command: String): List<String> {
        val tokens = mutableListOf<String>()
        val current = StringBuilder()
        var inWord = false
        var quote: Char? = null
        var i = 0
        fun end() {
            if (inWord) tokens += current.toString()
            current.setLength(0)
            inWord = false
        }
        while (i < command.length) {
            val c = command[i]
            when {
                quote != null -> if (c == quote) quote = null else if (c == '\\' && quote == '"' && i + 1 < command.length) current.append(command[++i]) else current.append(c)
                c == '"' || c == '\'' -> { quote = c; inWord = true }
                c == '\\' && i + 1 < command.length -> { current.append(command[++i]); inWord = true }
                c.isWhitespace() -> end()
                c == ';' || c == '|' || c == '&' -> {
                    end()
                    val double = i + 1 < command.length && command[i + 1] == c && c != ';'
                    tokens += if (double) "$c$c" else c.toString()
                    if (double) i++
                }
                else -> { current.append(c); inWord = true }
            }
            i++
        }
        end()
        return tokens
    }

    /** [word] as one shell word (quoted when needed). */
    fun quote(word: String): String = if (word.isNotEmpty() && word.none { it.isWhitespace() || it in "\"'\\;&|" }) word else "'" + word.replace("'", "'\\''") + "'"
}
