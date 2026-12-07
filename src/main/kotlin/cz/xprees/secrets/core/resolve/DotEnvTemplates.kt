package cz.xprees.secrets.core.resolve

import cz.xprees.secrets.core.envspec.EnvSpecParser
import cz.xprees.secrets.core.envspec.EnvSpecValue

/**
 * `.env` **templates**: committed files that list the variables an app expects, without real values (`.env.example`,
 * `.env.sample`, `.env.template`, `.env.dist`, and the same words before `.env`: `example.env`, `sample.env`, …).
 *
 * - Which names count: [isTemplate]. A directory's template is any of [NAMES] that exists there.
 * - Which keys are **required**: [keys]. A key without a value (`KEY=`, `KEY=""`, or only a binding comment) is required; a key
 *   with a placeholder value (`PORT=3000`, `API_URL=https://example.com`) is optional, the app has something to start from.
 *   An env-spec decorator on the key wins: `# @required` makes it required, `# @optional` optional.
 * - Writing them never takes a value from anywhere: [merge] appends `KEY=` lines; [instantiate] binds lines to references.
 *
 * Pure text logic, unit tested without the IDE.
 */
object DotEnvTemplates {
    /**
     * The words that make a `.env` file a template. The one definition of template names: [isTemplate],
     * [cz.xprees.secrets.core.envspec.EnvFileNames] (never an environment), [DotEnvComparison] and the move action use it.
     */
    val SUFFIXES = listOf("example", "sample", "template", "dist")

    /**
     * Committed **defaults files** that aren't templates: `.env.schema` (varlock's schema, the lowest layer) and `.env.defaults`
     * (dotenv-flow's lowest layer). Launches read them (they hold real default values), so they are not templates; they belong to
     * no environment either, so they are never moved to the secret manager as an environment's values and are listed with the
     * templates when comparing `.env` files.
     */
    val DEFAULTS_SUFFIXES = listOf("schema", "defaults")

    /** Whether [fileName] is a defaults file ([DEFAULTS_SUFFIXES]): `.env.schema`, `.env.defaults` (also `schema.env`, `defaults.env`). */
    fun isDefaults(fileName: String): Boolean {
        val name = fileName.lowercase()
        return DEFAULTS_SUFFIXES.any { name == ".env.$it" || name == "$it.env" }
    }

    /** The template names looked for in a directory, in order of preference (the first one is created when none exists). */
    val NAMES: List<String> = SUFFIXES.map { ".env.$it" } + SUFFIXES.map { "$it.env" }

    /** The name a new template gets. */
    val DEFAULT_NAME: String = NAMES.first()

    /**
     * Whether [fileName] is a template: one of [NAMES], a `.env.` name whose last part is a template word (`.env.local.example`),
     * or a `.env` name whose part before `.env` ends with one (`app.example.env`). Letter case is ignored.
     */
    fun isTemplate(fileName: String): Boolean {
        val name = fileName.lowercase()
        if (name in NAMES) return true
        if (name.startsWith(".env.")) return name.substringAfterLast('.') in SUFFIXES
        if (name.endsWith(".env") && name.length > 4) return name.removeSuffix(".env").substringAfterLast('.') in SUFFIXES
        return false
    }

    /** One key of a template. */
    data class Key(
        val name: String,
        /** Whether a launch is expected to provide it (see the class comment). */
        val required: Boolean,
        /** Where the key's name is in the text (start inclusive, end exclusive). */
        val start: Int,
        val end: Int,
    )

    /** The keys of the template [text], in order, each once (the last definition counts). */
    fun keys(text: String): List<Key> {
        val result = LinkedHashMap<String, Key>()
        for (item in EnvSpecParser.parse(text).items) {
            val empty = when (val value = item.value) {
                null -> true
                is EnvSpecValue.Literal -> value.value.isEmpty()
                else -> false
            }
            val required = item.decorator("required")?.booleanValue
                ?: item.decorator("optional")?.booleanValue?.not()
                ?: empty
            result.remove(item.key)
            result[item.key] = Key(item.key, required, item.keyRange.first, item.keyRange.last + 1)
        }
        return result.values.toList()
    }

    fun requiredKeys(text: String): List<String> = keys(text).filter { it.required }.map { it.name }

    private val COMMENTED = Regex("""^[ \t]*#[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*=""", RegexOption.MULTILINE)

    /** Every key [text] names: its keys and commented-out ones (`# OPTIONAL_KEY=`, a common way to document an optional key). */
    fun mentionedKeys(text: String): Set<String> = keys(text).map { it.name }.toSet() + COMMENTED.findAll(text).map { it.groupValues[1] }

    /**
     * [template] (null or empty: a new file) with a `KEY=` line appended for each of [keys] it doesn't mention yet
     * ([mentionedKeys]), in the order given. Nothing else changes: comments, order, values and keys missing from [keys] stay.
     * Keys that aren't dotenv names ([invalidKeys], e.g. a secret's name with a line break) are never written.
     */
    fun merge(template: String?, keys: Collection<String>): String {
        val text = template.orEmpty()
        val added = missing(text, keys)
        if (added.isEmpty()) return text
        val lineEnd = if ("\r\n" in text) "\r\n" else "\n"
        return buildString {
            append(text)
            if (text.isNotEmpty() && !text.endsWith("\n")) append(lineEnd)
            added.forEach { append(it).append('=').append(lineEnd) }
        }
    }

    /** The keys of [keys] that [merge] would add to [template]. */
    fun missing(template: String?, keys: Collection<String>): List<String> {
        val mentioned = mentionedKeys(template.orEmpty())
        return keys.distinct().filter { it !in mentioned && EnvNames.isDotEnvName(it) }
    }

    /** The keys of [keys] that [merge] leaves out because they aren't dotenv names ([EnvNames.isDotEnvName]). */
    fun invalidKeys(keys: Collection<String>): List<String> = keys.distinct().filterNot { EnvNames.isDotEnvName(it) }

    private val ASSIGNMENT = Regex("""^([ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*=)([^\r\n]*)""", RegexOption.MULTILINE)

    /**
     * A `.env` file made from the template [text]: each line whose key has an entry in [references] becomes `KEY= # reference`
     * (a binding comment, as *Bind to Secret* writes it); the other lines, comments and placeholders stay as they are. Lines that
     * already hold a reference or a binding of [schemes], and multi-line values, are left alone.
     */
    fun instantiate(text: String, references: Map<String, String>, schemes: Collection<String>): String {
        val result = StringBuilder()
        var last = 0
        for (match in ASSIGNMENT.findAll(text)) {
            val key = match.groupValues[2]
            val reference = references[key] ?: continue
            val rest = match.groupValues[3]
            if (!bindable(rest, schemes)) continue
            val range = match.groups[3]!!.range
            result.append(text, last, range.first).append(" # ").append(reference)
            last = range.last + 1
        }
        return result.append(text, last, text.length).toString()
    }

    /** Whether the text after `=` may be replaced by a binding: one line, not a reference or a binding already. */
    private fun bindable(rest: String, schemes: Collection<String>): Boolean {
        val body = rest.trim()
        val quote = body.firstOrNull()
        if ((quote == '"' || quote == '`' || quote == '\'') && body.indexOf(quote, 1) < 0) return false
        if (schemes.any { body.startsWith("$it://", ignoreCase = true) }) return false
        val value = DotEnv.parse("K=$rest", schemes)["K"].orEmpty()
        return schemes.none { value.startsWith("$it://", ignoreCase = true) }
    }
}
