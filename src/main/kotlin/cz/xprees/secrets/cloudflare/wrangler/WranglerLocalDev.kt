package cz.xprees.secrets.cloudflare.wrangler

import cz.xprees.secrets.core.resolve.EnvNames
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * How `wrangler dev` and the Cloudflare Vite plugin get local secrets, as Wrangler 4.171.0 implements it (`getVarsForDev` in
 * `wrangler-dist/cli.js`, shared with `@cloudflare/vite-plugin` 1.72.1 through `unstable_getVarsForDev`):
 *
 * 1. Next to the Wrangler file, `.dev.vars.<env>` (with `--env`) else `.dev.vars`: when one exists, **only it** is read; neither
 *    `.env` files nor the process environment count.
 * 2. Otherwise (unless `CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV=false`) `.env`, `.env.local`, `.env.<env>`, `.env.<env>.local` are
 *    merged, and the **process environment** goes on top when the Worker declares `secrets` (only the `secrets.required` names
 *    are then kept) or `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` (every variable of the process becomes a local binding).
 *
 * So EnvBridge can hand values to a local Worker without writing them anywhere: as process variables of the launch, with
 * `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` where the Worker has no `secrets` ([WranglerLaunch]). Only `.dev.vars` (which shuts the
 * process environment out) needs values on disk ([DevVarsFill]). Pure helpers here: names, quoting, merging, file writes.
 */
object WranglerLocalDev {
    const val DEV_VARS = ".dev.vars"
    const val INCLUDE_PROCESS_ENV = "CLOUDFLARE_INCLUDE_PROCESS_ENV"
    const val LOAD_FROM_DOT_ENV = "CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV"
    const val CLOUDFLARE_ENV = "CLOUDFLARE_ENV"

    /** The Cloudflare Vite plugin's package: a Vite launch of a package that depends on it runs a Worker locally. */
    const val VITE_PLUGIN = "@cloudflare/vite-plugin"

    /** What `.gitignore` gets for `.dev.vars` files (Cloudflare's own advice) and for Wrangler's local state. */
    const val DEV_VARS_PATTERN = ".dev.vars*"
    const val STATE_PATTERN = ".wrangler/"

    private val SAFE_ENV = Regex("""[A-Za-z0-9_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*""")

    /** Wrangler's own lookup order: every directory up for `wrangler.json`, then for `.jsonc`, then for `.toml`. */
    private val CONFIG_ORDER = listOf("wrangler.json", "wrangler.jsonc", "wrangler.toml")

    fun safeEnv(env: String?): String? = env?.takeIf { SAFE_ENV.matches(it) }

    fun isDevVars(name: String) = name == DEV_VARS || name.startsWith("$DEV_VARS.")

    /** The `.dev.vars` file for [env]: `.dev.vars.<env>`, or `.dev.vars` for the top level. */
    fun devVarsName(env: String?): String = safeEnv(env)?.let { "$DEV_VARS.$it" } ?: DEV_VARS

    /** The `.env` file for [env] that EnvBridge writes references into: `.env.<env>`, or `.env` for the top level. */
    fun dotEnvName(env: String?): String = safeEnv(env)?.let { ".env.$it" } ?: ".env"

    /** The `.dev.vars` file Wrangler reads in [directory] for [env] (`.dev.vars.<env>` first), or null when there is none. */
    fun loadedDevVars(directory: Path, env: String?): Path? =
        listOfNotNull(safeEnv(env)?.let { "$DEV_VARS.$it" }, DEV_VARS).map(directory::resolve).firstOrNull { Files.isRegularFile(it) }

    /** The Wrangler file a launch in [start] uses, looked up like Wrangler does, not above [stop] (the project directory). */
    fun findConfig(start: Path, stop: Path?): Path? {
        for (name in CONFIG_ORDER) {
            var dir: Path? = start.toAbsolutePath().normalize()
            while (dir != null) {
                val file = dir.resolve(name)
                if (Files.isRegularFile(file)) return file
                if (stop != null && dir == stop.toAbsolutePath().normalize()) break
                dir = dir.parent
            }
        }
        return null
    }

    /**
     * [value] as a `.dev.vars` value that Wrangler's dotenv parser (the `dotenv` package) reads back exactly, or null when there
     * is no such form: bare when it has only safe characters; else single quotes (literal, may span lines); backticks when it
     * holds a `'`; double quotes when it holds both (only when it has no `\n` / `\r` escape that dotenv would expand). Carriage
     * returns and a value with all three quote kinds can't be written. Leading or trailing whitespace is kept by the quotes.
     */
    fun quote(value: String): String? {
        if ('\r' in value) return null
        if (value.isNotEmpty() && value.all { it.isLetterOrDigit() && it.code < 128 || it in "_-./:@+=,%~^" }) return value
        if ('\'' !in value) return "'$value'"
        if ('`' !in value) return "`$value`"
        if ('"' !in value && !value.contains("\\n") && !value.contains("\\r")) return "\"$value\""
        return null
    }

    private val ASSIGNMENT = Regex("""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=(.*)$""")

    /**
     * [text] (a dotenv file) with [lines] (name -> the text after `NAME=`, already quoted) written in: an existing assignment of
     * a name is replaced where it is (every one of them, multi-line quoted values included), new names are appended in order.
     * Everything else stays as it was. A name that isn't a dotenv name ([EnvNames.isDotEnvName]) is never written: callers
     * refuse those first and say so ([DevVarsFill.rows]); this is the last line of defence.
     */
    fun merge(text: String, entries: Map<String, String>): String {
        val lines = entries.filterKeys { EnvNames.isDotEnvName(it) }
        if (lines.isEmpty()) return text
        val normalized = text.replace("\r\n", "\n")
        val source = if (normalized.isEmpty()) emptyList() else normalized.removeSuffix("\n").split('\n')
        val out = mutableListOf<String>()
        val written = HashSet<String>()
        var i = 0
        while (i < source.size) {
            val line = source[i]
            val match = ASSIGNMENT.find(line)
            val name = match?.groupValues?.get(1)
            // A value that opens a quote and doesn't close it on its line goes on until the line that closes it
            var end = i
            if (match != null) {
                val value = match.groupValues[2].trimStart()
                val q = value.firstOrNull()
                if (q == '\'' || q == '"' || q == '`') {
                    var closed = value.indexOf(q, 1) >= 0
                    while (!closed && end + 1 < source.size) {
                        end++
                        closed = q in source[end]
                    }
                    if (!closed) end = i
                }
            }
            if (name != null && name in lines) {
                if (written.add(name)) out += "$name=${lines.getValue(name)}"
            } else {
                for (k in i..end) out += source[k]
            }
            i = end + 1
        }
        val added = lines.filterKeys { it !in written }
        if (added.isNotEmpty()) {
            while (out.isNotEmpty() && out.last().isEmpty()) out.removeAt(out.size - 1)
            added.forEach { (name, value) -> out += "$name=$value" }
        }
        return out.joinToString("\n") + "\n"
    }

    /**
     * Writes [text] to [file] readable by the current user only (`rw-------` where the file system has POSIX permissions;
     * elsewhere the directory's access rules apply): a new private file next to it, then moved over it, so the content is never
     * readable by others, not even for a moment.
     */
    fun writePrivate(file: Path, text: String) {
        val directory = file.toAbsolutePath().parent
        val posix = runCatching { Files.getFileStore(directory).supportsFileAttributeView("posix") }.getOrDefault(false)
        val ownerOnly = PosixFilePermissions.fromString("rw-------")
        val temp = if (posix) {
            Files.createTempFile(directory, ".envbridge-", ".tmp", PosixFilePermissions.asFileAttribute(ownerOnly))
        } else {
            Files.createTempFile(directory, ".envbridge-", ".tmp")
        }
        try {
            Files.writeString(temp, text)
            try {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING)
            }
            if (posix) Files.setPosixFilePermissions(file, ownerOnly)
        } finally {
            Files.deleteIfExists(temp)
        }
    }
}

/**
 * A small reading of `.gitignore` files, enough to tell whether a file EnvBridge writes is ignored: the `.gitignore` files from
 * the file's directory up to the repository root (the directory with `.git`) or [stop], with `!` negation, `/` anchoring, a
 * trailing `/` for directories, `*`, `?` and `**`. Global excludes and `.git/info/exclude` aren't read, so the answer can be
 * "not ignored" for a file that is (then EnvBridge only offers to add a line that isn't needed).
 */
object GitIgnore {
    /** Whether [file] (relative paths count from each `.gitignore`'s directory) is ignored. */
    fun isIgnored(file: Path, stop: Path?): Boolean {
        val target = file.toAbsolutePath().normalize()
        val directories = generateSequence(target.parent) { dir ->
            if (Files.isDirectory(dir.resolve(".git")) || Files.isRegularFile(dir.resolve(".git"))) null
            else if (stop != null && dir == stop.toAbsolutePath().normalize()) null
            else dir.parent
        }.toList().reversed()
        var ignored = false
        for (dir in directories) {
            val ignoreFile = dir.resolve(".gitignore")
            // Git doesn't follow a symbolic link named .gitignore in the work tree, so neither does this (and it reads nothing through one)
            if (!Files.isRegularFile(ignoreFile, java.nio.file.LinkOption.NOFOLLOW_LINKS)) continue
            val lines = runCatching { Files.readAllLines(ignoreFile) }.getOrNull() ?: continue
            val relative = dir.relativize(target).toString().replace('\\', '/')
            matches(lines, relative)?.let { ignored = it }
        }
        return ignored
    }

    /** What [lines] say about [relative] (a file): true ignored, false re-included, null nothing. The last matching line wins. */
    fun matches(lines: List<String>, relative: String): Boolean? {
        var result: Boolean? = null
        val parts = relative.split('/')
        for (raw in lines) {
            var pattern = raw.trimEnd()
            if (pattern.isEmpty() || pattern.startsWith("#")) continue
            val negated = pattern.startsWith("!")
            if (negated) pattern = pattern.substring(1)
            val directoryOnly = pattern.endsWith("/")
            pattern = pattern.trimEnd('/')
            if (pattern.isEmpty()) continue
            val anchored = pattern.startsWith("/") || pattern.contains('/')
            pattern = pattern.trimStart('/')
            val regex = globToRegex(pattern)
            val hit = if (anchored) {
                // The file itself, or one of its parent directories
                (1..parts.size).any { n -> (n < parts.size || !directoryOnly) && regex.matches(parts.take(n).joinToString("/")) }
            } else {
                parts.indices.any { index -> (index < parts.size - 1 || !directoryOnly) && regex.matches(parts[index]) }
            }
            if (hit) result = !negated
        }
        return result
    }

    private fun globToRegex(glob: String): Regex = Regex(
        buildString {
            var i = 0
            while (i < glob.length) {
                val c = glob[i]
                when {
                    c == '*' && glob.startsWith("**/", i) -> { append("(?:.*/)?"); i += 2 }
                    c == '*' && glob.startsWith("**", i) -> { append(".*"); i++ }
                    c == '*' -> append("[^/]*")
                    c == '?' -> append("[^/]")
                    c == '\\' && i + 1 < glob.length -> { append(Regex.escape(glob[i + 1].toString())); i++ }
                    else -> append(Regex.escape(c.toString()))
                }
                i++
            }
        },
    )

    /** The `.gitignore` to add a line to: the repository root's (the directory with `.git`) else [stop]'s, else [file]'s directory's. */
    fun ignoreFileFor(file: Path, stop: Path?): Path {
        var dir: Path? = file.toAbsolutePath().normalize().parent
        while (dir != null) {
            if (Files.exists(dir.resolve(".git"))) return dir.resolve(".gitignore")
            if (stop != null && dir == stop.toAbsolutePath().normalize()) return dir.resolve(".gitignore")
            dir = dir.parent
        }
        return file.toAbsolutePath().parent.resolve(".gitignore")
    }
}
