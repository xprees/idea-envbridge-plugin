package cz.xprees.secrets.core.resolve

/**
 * Which environment variable names EnvBridge accepts where. Names come from secret managers (every key of a scope import), so
 * whoever can write to a bound environment chooses them: they are checked before they reach a process or a file.
 *
 * - [isPortableName]: names written into text a shell runs (*Load Secrets into Terminal*): letters, digits and `_`, not starting
 *   with a digit. The only names every shell can set without quoting, so nothing in them is ever parsed as code.
 * - [isDotEnvName]: names written into `.env`, `.env.example` and `.dev.vars` files: the key grammar the dotenv parsers read back
 *   (also `.` and `-`, used by e.g. Spring). No whitespace, quote, `=`, `#`, `$` or line break, so a name can't add a line or
 *   change one.
 * - [isProcessName]: names passed to a process as a map (run configurations, new terminal tabs, Docker), where no shell parses
 *   them: anything but an empty name, `=` (the separator of the OS environment block), NUL or other control characters.
 */
object EnvNames {
    private val PORTABLE = Regex("""[A-Za-z_][A-Za-z0-9_]*""")
    private val DOTENV = Regex("""[A-Za-z_][A-Za-z0-9_.\-]*""")

    /** How many characters of a rejected name a message shows. */
    private const val DISPLAY_LENGTH = 48

    fun isPortableName(name: String): Boolean = PORTABLE.matches(name)

    fun isDotEnvName(name: String): Boolean = DOTENV.matches(name)

    fun isProcessName(name: String): Boolean = name.isNotEmpty() && name.none { it == '=' || Character.isISOControl(it) }

    /**
     * [name] for a message: control characters (line breaks, escape sequences, NUL) escaped, cut to [DISPLAY_LENGTH] characters.
     * For names only, never values.
     */
    fun display(name: String): String {
        val escaped = buildString {
            for (c in name) {
                when {
                    c == '\n' -> append("\\n")
                    c == '\r' -> append("\\r")
                    c == '\t' -> append("\\t")
                    Character.isISOControl(c) || c == ' ' || c == ' ' -> append("\\u%04x".format(c.code))
                    else -> append(c)
                }
            }
        }
        return if (escaped.length <= DISPLAY_LENGTH) escaped else escaped.take(DISPLAY_LENGTH) + "…"
    }

    /** [names] for a message: each [display]ed, comma-separated; empty names shown as `""`. */
    fun displayAll(names: Collection<String>): String = names.joinToString(", ") { if (it.isEmpty()) "\"\"" else display(it) }
}
