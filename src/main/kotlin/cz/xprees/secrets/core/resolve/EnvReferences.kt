package cz.xprees.secrets.core.resolve

import com.intellij.openapi.progress.ProgressManager
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.reference.SecretReference

/**
 * Finds environment variable names in source text, language-agnostically: the common ways code reads environment variables,
 * `${VAR}` placeholders (Compose, YAML, Spring properties, shell) and secret references (`infisical://KEY`). Pure text
 * matching, so it works in every IDE and file type without depending on language plugins.
 */
object EnvReferences {

    enum class Kind {
        /** Code reading a variable: `System.getenv("X")`, `process.env.X`, `os.environ["X"]`, … */
        CODE,

        /** A `${X}` placeholder. */
        PLACEHOLDER,

        /** A secret reference: `infisical://X`. [Found.reference] is set. */
        REFERENCE,
    }

    /** A variable name at [start] until [end] (exclusive) in the text. */
    data class Found(
        val name: String,
        val start: Int,
        val end: Int,
        val kind: Kind,
        val reference: SecretReference? = null,
        /** A varlock secret function (`infisical()`) standing for [reference]: it follows varlock's environment, not the file name's. */
        val varlock: Boolean = false,
    )

    private const val NAME = """([A-Za-z_][A-Za-z0-9_.\-]*)"""

    /** Patterns whose group 1 is a complete variable name. */
    private val CODE_PATTERNS: List<Regex> = listOf(
        // Java, Kotlin, Scala, Groovy: System.getenv("X"); Python os.getenv; PHP/C getenv; Deno.env.get
        Regex("""\b(?:getenv|Getenv|LookupEnv|GetEnvironmentVariable|getEnv|get_env)\s*\(\s*["']$NAME["']"""),
        Regex("""\bDeno\.env\.get\s*\(\s*["']$NAME["']"""),
        // JavaScript / TypeScript: process.env.X, process.env["X"], Bun.env.X, import.meta.env.X
        Regex("""\b(?:process\.env|Bun\.env|import\.meta\.env)\.$NAME"""),
        Regex("""\b(?:process\.env|Bun\.env|import\.meta\.env)\[\s*["']$NAME["']\s*\]"""),
        // Python: os.environ["X"], os.environ.get("X"); Ruby: ENV["X"], ENV.fetch("X")
        Regex("""\b(?:environ|ENV)\[\s*["']$NAME["']\s*\]"""),
        Regex("""\b(?:environ|ENV)\.(?:get|fetch)\s*\(\s*["']$NAME["']"""),
        // Rust: std::env::var("X"); Laravel/Django helpers: env("X")
        Regex("""\benv::var(?:_os)?\s*\(\s*"$NAME""""),
        Regex("""(?<![\w.])env\s*\(\s*["']$NAME["']"""),
    )

    private val PLACEHOLDER = Regex("""\$\{$NAME(?:[:?\-=][^}]*)?}""")

    /** Completion contexts: the text before the caret ends inside a variable name; group 1 is the typed part. */
    private val COMPLETION_PATTERNS: List<Regex> = listOf(
        Regex("""\b(?:getenv|Getenv|LookupEnv|GetEnvironmentVariable|getEnv|get_env)\s*\(\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\bDeno\.env\.get\s*\(\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\b(?:process\.env|Bun\.env|import\.meta\.env)\.([A-Za-z0-9_]*)$"""),
        Regex("""\b(?:process\.env|Bun\.env|import\.meta\.env)\[\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\b(?:environ|ENV)\[\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\b(?:environ|ENV)\.(?:get|fetch)\s*\(\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\benv::var(?:_os)?\s*\(\s*"([A-Za-z0-9_.\-]*)$"""),
        Regex("""(?<![\w.])env\s*\(\s*["']([A-Za-z0-9_.\-]*)$"""),
        Regex("""\$\{([A-Za-z0-9_.\-]*)$"""),
    )

    /** Files larger than this are not scanned (generated or minified files). */
    const val MAX_TEXT_LENGTH = 512 * 1024

    /**
     * Lines longer than this are not scanned for placeholders and references (minified or generated lines): it bounds the work a
     * hostile line can cause, whatever the patterns do with it.
     */
    const val MAX_LINE_LENGTH = 8 * 1024

    /**
     * Every variable name and secret reference in [text]. Placeholders and references are looked for line by line (lines longer
     * than [MAX_LINE_LENGTH] are skipped), and the work is cancellable ([ProgressManager.checkCanceled]): this runs in read
     * actions on the editor's text, which a repository chooses.
     */
    fun find(text: CharSequence, schemes: Collection<String>): List<Found> {
        if (text.length > MAX_TEXT_LENGTH) return emptyList()
        val result = mutableListOf<Found>()
        for (pattern in CODE_PATTERNS) {
            ProgressManager.checkCanceled()
            pattern.findAll(text).forEach { m -> m.groups[1]?.let { g -> result += Found(g.value, g.range.first, g.range.last + 1, Kind.CODE) } }
        }
        val schemePatterns = schemes.map { scheme ->
            val escaped = Regex.escape(scheme)
            Triple(
                scheme,
                Regex("""(?i)"($escaped://[^"\r\n]*)"|'($escaped://[^'\r\n]*)'|`($escaped://[^`\r\n]*)`"""),
                Regex("""(?i)\b$escaped://[^\s"'`<>,;)\]}]+"""),
            )
        }
        forEachLine(text) { lineStart, lineEnd ->
            ProgressManager.checkCanceled()
            if (lineEnd - lineStart > MAX_LINE_LENGTH) return@forEachLine
            val line = text.subSequence(lineStart, lineEnd).toString()
            PLACEHOLDER.findAll(line).forEach { m ->
                m.groups[1]?.let { g -> result += Found(g.value, lineStart + g.range.first, lineStart + g.range.last + 1, Kind.PLACEHOLDER) }
            }
            for ((scheme, quoted, plain) in schemePatterns) {
                // References with spaces in their names (1Password labels: op://Private/Stripe/api key), where the extent is clear: the
                // whole of a quoted string, or the whole value of a KEY= line up to a ` # comment`. Elsewhere a space ends a reference.
                val spaced = mutableListOf<IntRange>()
                val extents = quoted.findAll(line).mapNotNull { m -> (1..3).firstNotNullOfOrNull { m.groups[it]?.range } } +
                    listOfNotNull(assignmentValue(line, scheme))
                for (range in extents) {
                    val value = line.substring(range.first, range.last + 1)
                    // Blanks at the edge are a typo, not part of a name (as the grammars say): the plain match below takes it to the blank
                    if (value.none(Char::isWhitespace) || value != value.trim() || spaced.any { range.first in it }) continue
                    val reference = runCatching { SecretReference.parse(value, listOf(scheme)) }.getOrNull() ?: continue
                    spaced += range
                    if (reference.key != null) result += Found(reference.key, lineStart + range.first, lineStart + range.last + 1, Kind.REFERENCE, reference)
                }
                plain.findAll(line).forEach { m ->
                    if (spaced.any { m.range.first in it }) return@forEach
                    val reference = runCatching { SecretReference.parse(m.value, listOf(scheme)) }.getOrNull()
                    if (reference?.key != null) result += Found(reference.key, lineStart + m.range.first, lineStart + m.range.last + 1, Kind.REFERENCE, reference)
                }
            }
        }
        return result.distinctBy { it.start to it.end }.sortedBy { it.start }
    }

    /** Calls [action] with the start and end (exclusive, before the terminator) of each line of [text] (`\n`, `\r\n` or `\r`). */
    private inline fun forEachLine(text: CharSequence, action: (Int, Int) -> Unit) {
        var start = 0
        var i = 0
        while (i < text.length) {
            val c = text[i]
            if (c == '\n' || c == '\r') {
                action(start, i)
                if (c == '\r' && i + 1 < text.length && text[i + 1] == '\n') i++
                start = i + 1
            }
            i++
        }
        action(start, text.length)
    }

    /**
     * The value of a `KEY=scheme://…` line (optionally `export KEY=`), up to a ` # comment` and trailing blanks, as a range in
     * [line]; null when the line isn't one or the value holds a quote. A linear hand-written scan: the equivalent regex
     * (`=[ \t]*(scheme://[^"'`]*?)(?:[ \t]+#.*)?[ \t]*$`) backtracks quadratically on a long run of blanks.
     */
    internal fun assignmentValue(line: String, scheme: String): IntRange? {
        var i = 0
        val n = line.length
        fun blanks() { while (i < n && (line[i] == ' ' || line[i] == '\t')) i++ }
        blanks()
        if (line.regionMatches(i, "export", 0, 6, ignoreCase = true) && i + 6 < n && (line[i + 6] == ' ' || line[i + 6] == '\t')) {
            i += 6
            blanks()
        }
        if (i >= n || !(line[i].isAsciiLetter() || line[i] == '_')) return null
        i++
        while (i < n && (line[i].isAsciiLetter() || line[i].isAsciiDigit() || line[i] == '_' || line[i] == '.' || line[i] == '-')) i++
        blanks()
        if (i >= n || line[i] != '=') return null
        i++
        blanks()
        val valueStart = i
        val prefix = "$scheme://"
        if (!line.regionMatches(valueStart, prefix, 0, prefix.length, ignoreCase = true)) return null
        // The value ends at the first place where only blanks, or blanks then `#` and a comment, follow; it may hold no quote
        var p = valueStart + prefix.length
        while (true) {
            if (p >= n) return valueStart until n
            val c = line[p]
            when {
                c == '"' || c == '\'' || c == '`' -> return null
                c == ' ' || c == '\t' -> {
                    var r = p
                    while (r < n && (line[r] == ' ' || line[r] == '\t')) r++
                    if (r >= n || line[r] == '#') return valueStart until p
                    p = r
                }
                else -> p++
            }
        }
    }

    private fun Char.isAsciiLetter() = this in 'a'..'z' || this in 'A'..'Z'

    private fun Char.isAsciiDigit() = this in '0'..'9'

    /**
     * When [linePrefix] (the line up to the caret) ends inside a reference whose grammar completes names itself
     * ([ReferenceGrammar.completionContext]: `op://vault/item/field`, `vault://mount/path#key`), its scheme and what is typed.
     */
    fun referenceCompletion(linePrefix: String, schemes: Collection<String>): Pair<String, ReferenceCompletion>? {
        for (scheme in schemes) {
            val start = Regex("""(?i)\b${Regex.escape(scheme)}://""").findAll(linePrefix).lastOrNull() ?: continue
            val body = linePrefix.substring(start.range.last + 1)
            val grammar = SecretReference.grammarFor(scheme)
            if (body.any { it in "\"'`<>" } || (!grammar.allowsSpaces && body.any(Char::isWhitespace))) continue
            grammar.completionContext(body)?.let { return scheme to it }
        }
        return null
    }

    /** Where a `.env` line can take a reference's scheme ([schemeCompletion]). */
    enum class SchemePlace {
        /** A binding comment after the value: `KEY= # inf`, `KEY=fallback # ` */
        COMMENT,

        /** The value itself, still letters only: `KEY=inf` */
        VALUE,
    }

    /**
     * When [linePrefix] (a `.env` line up to the caret) is where a reference's scheme goes, the place and the letters typed of
     * it: after the `#` of a variable line's comment, or as its value while that is still letters only. Comment lines and
     * decorator comments (`# @required`) are not such a place.
     */
    fun schemeCompletion(linePrefix: String): Pair<SchemePlace, String>? {
        SCHEME_IN_COMMENT.find(linePrefix)?.let { return SchemePlace.COMMENT to it.groupValues[1] }
        SCHEME_AS_VALUE.find(linePrefix)?.let { return SchemePlace.VALUE to it.groupValues[1] }
        return null
    }

    // A comment needs a space before its `#` after a value (`KEY=a#b` is the value `a#b`), not after an empty one
    private const val DOTENV_NAME = """^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.\-]*\s*="""
    private val SCHEME_IN_COMMENT = Regex(DOTENV_NAME + """(?:(?:"[^"\n]*"|'[^'\n]*'|[^\s#"']+)\s+|\s*)#\s*([A-Za-z0-9]*)$""")
    private val SCHEME_AS_VALUE = Regex(DOTENV_NAME + """([A-Za-z]*)$""")

    /** The partially typed variable name when [linePrefix] (the line up to the caret) is a place to complete one. */
    fun completionPrefix(linePrefix: String, schemes: Collection<String>): String? {
        for (pattern in COMPLETION_PATTERNS) pattern.find(linePrefix)?.let { return it.groupValues[1] }
        for (scheme in schemes) {
            // infisical://partial, infisical://folder/partial, infisical://env:folder/partial: complete the key
            Regex("""(?i)\b${Regex.escape(scheme)}://(?:[A-Za-z0-9_.\-]+:)?(?:[^\s"'?/:]+/)*([A-Za-z0-9_.\-]*)$""").find(linePrefix)?.let { return it.groupValues[1] }
        }
        return null
    }
}
