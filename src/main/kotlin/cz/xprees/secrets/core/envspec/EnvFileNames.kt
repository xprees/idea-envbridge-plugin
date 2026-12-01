package cz.xprees.secrets.core.envspec

import cz.xprees.secrets.core.resolve.DotEnvTemplates

/**
 * How secret manager environments and `.env.[name]` file names map to each other, in both directions (pure, no platform
 * dependencies; the project's table comes from `ProjectSecretsSettings.envFileNames()`).
 *
 * **Environment → file suffixes** ([suffixesFor]): the environment's own name first, then its other names: the project's table
 * row for it when it has one ([mapping], e.g. `prod → production, live`), otherwise the built-in aliases ([ALIASES]:
 * `dev`/`development`, `prod`/`production`, `stage`/`staging`, `test`/`testing`). So environment `dev` reads `.env.dev` and
 * `.env.development`, and environment `production` reads `.env.production` and `.env.prod`. A table row replaces the aliases
 * of that environment (`dev → dev` turns them off). The order is the order of preference: on a conflict the first suffix wins.
 *
 * **File name → environment** ([environmentFor]): `.env.<x>` and `.env.<x>.local` (also `<x>.env` and `<x>.local.env`) belong
 * to the environment of the bound project whose suffixes contain `<x>` (letter case ignored), its own name preferred
 * (`.env.production` is `production` when the project has such an environment, else `prod`). Files without an environment part
 * (`.env`, `.env.local`), defaults files (`.env.schema`, `.env.defaults`: [DotEnvTemplates.DEFAULTS_SUFFIXES]) and templates
 * (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`: [DotEnvTemplates.SUFFIXES]) belong to none, nor does a suffix no
 * known environment claims. Editor, launches and *Move File to Secret Manager…* all ask here.
 */
class EnvFileNames(
    /** The project's table: environment → its file suffixes, in preference order. */
    val mapping: Map<String, List<String>> = emptyMap(),
) {
    /** The file suffixes of [environment] in preference order (its own name first); only valid file name parts. */
    fun suffixesFor(environment: String): List<String> {
        val others = mapping[environment] ?: ALIASES.firstOrNull { group -> group.any { it.equals(environment, ignoreCase = true) } }.orEmpty()
        return (listOf(environment) + others).filter(::isValidSuffix).distinctBy { it.lowercase() }
    }

    /**
     * The environment of [knownEnvironments] that the file [fileName] (a bare name such as `.env.production.local`) belongs to,
     * or null when the name has no environment part or no known environment claims it.
     */
    fun environmentFor(fileName: String, knownEnvironments: Collection<String>): String? {
        val suffix = suffixOf(fileName) ?: return null
        val candidates = knownEnvironments.filter { environment -> suffixesFor(environment).any { it.equals(suffix, ignoreCase = true) } }
        return candidates.firstOrNull { it == suffix } ?: candidates.firstOrNull { it.equals(suffix, ignoreCase = true) } ?: candidates.firstOrNull()
    }

    override fun equals(other: Any?): Boolean = other is EnvFileNames && other.mapping == mapping

    override fun hashCode(): Int = mapping.hashCode()

    override fun toString(): String = "EnvFileNames(${format(mapping)})"

    companion object {
        /** The built-in aliases: each group's names stand for each other. */
        val ALIASES: List<List<String>> = listOf(
            listOf("dev", "development"),
            listOf("prod", "production"),
            listOf("stage", "staging"),
            listOf("test", "testing"),
        )

        /** Suffixes of templates, never an environment: the one definition, [DotEnvTemplates.SUFFIXES]. */
        val TEMPLATES: Set<String> = DotEnvTemplates.SUFFIXES.toSet()

        /** Name parts that already mean something in `.env.*` names: `local`, the defaults files and the templates. */
        private val RESERVED: Set<String> = setOf("local") + DotEnvTemplates.DEFAULTS_SUFFIXES + TEMPLATES

        private val SAFE = Regex("""[A-Za-z0-9_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*""")

        /** Built-in aliases only. */
        val DEFAULT = EnvFileNames()

        /**
         * Whether [suffix] can stand for an environment in `.env.<suffix>`: a plain file name part (letters, digits, `_`, `-`,
         * inner dots; no `/` or `..`), not one of the reserved parts (`local`, `schema`, `defaults`, the template names) and not
         * ending in `.local`.
         */
        fun isValidSuffix(suffix: String): Boolean {
            if (!SAFE.matches(suffix)) return false
            val parts = suffix.lowercase().split('.')
            return parts.first() !in RESERVED && parts.last() !in RESERVED
        }

        /**
         * The environment part of a `.env` file name: `production` for `.env.production`, `.env.production.local`,
         * `production.env` and `production.local.env`; null for names without one (`.env`, `.env.local`), defaults files
         * (`.env.schema`, `.env.defaults`), templates (`.env.example`, `.env.production.example`, also `.env.example.local`) and
         * names that aren't `.env` files.
         */
        fun suffixOf(fileName: String): String? {
            if (isTemplate(fileName)) return null
            val rest = when {
                fileName.startsWith(".env.") -> fileName.removePrefix(".env.").let { if (it.endsWith(".local")) it.removeSuffix(".local") else it }
                fileName.endsWith(".env") && !fileName.startsWith(".") -> fileName.removeSuffix(".env").let { if (it.endsWith(".local")) it.removeSuffix(".local") else it }
                else -> return null
            }
            if (rest.isEmpty() || rest.lowercase().split('.').any { it in TEMPLATES }) return null
            return rest.takeIf(::isValidSuffix)
        }

        /** Whether [fileName] is a template ([DotEnvTemplates.isTemplate]: `.env.example`, `.env.local.example`, `example.env`, …). */
        fun isTemplate(fileName: String): Boolean = DotEnvTemplates.isTemplate(fileName)

        /**
         * The table as stored: one row per line, `environment = suffix, suffix`. Rows without an environment or without a valid
         * suffix are left out ([problems] says why), as are invalid suffixes.
         */
        fun parse(text: String?): Map<String, List<String>> {
            val result = LinkedHashMap<String, List<String>>()
            for ((environment, suffixes) in rows(text)) {
                val valid = suffixes.filter(::isValidSuffix).distinct()
                if (isValidEnvironment(environment) && valid.isNotEmpty()) result[environment] = valid
            }
            return result
        }

        /** The stored form of a table (see [parse]). */
        fun format(mapping: Map<String, List<String>>): String =
            mapping.entries.joinToString("\n") { (environment, suffixes) -> "$environment = ${suffixes.joinToString(", ")}" }

        /** The raw rows of [text]: environment and its suffixes as written (blank lines skipped). */
        fun rows(text: String?): List<Pair<String, List<String>>> =
            text.orEmpty().lines().map(String::trim).filter(String::isNotEmpty).map { line ->
                val environment = line.substringBefore('=').trim()
                val suffixes = if ('=' in line) line.substringAfter('=').split(',', ' ', ';').map(String::trim).filter(String::isNotEmpty) else emptyList()
                environment to suffixes
            }

        /** What is wrong with the rows (environment, suffixes), one message per problem; empty when they can be saved. */
        fun problems(rows: List<Pair<String, List<String>>>): List<String> {
            val problems = mutableListOf<String>()
            val seen = HashSet<String>()
            for ((environment, suffixes) in rows) {
                if (environment.isEmpty() && suffixes.isEmpty()) continue
                when {
                    !isValidEnvironment(environment) -> problems += "'$environment' is not an environment name"
                    !seen.add(environment) -> problems += "$environment is listed twice"
                }
                if (suffixes.isEmpty()) problems += "${environment.ifEmpty { "?" }}: no file suffix"
                suffixes.filterNot(::isValidSuffix).forEach { problems += "${environment.ifEmpty { "?" }}: '$it' can't be a file name part (.env.$it)" }
            }
            return problems
        }

        private fun isValidEnvironment(environment: String): Boolean =
            environment.isNotEmpty() && environment.none { it.isWhitespace() || it == '=' || it == ',' || it == '/' }
    }
}
