package cz.xprees.secrets.core.resolve

/**
 * Environment variables that make a process or shell run code or load libraries they name, rather than just configure an app:
 * `NODE_OPTIONS=--require /tmp/x.js`, `BASH_ENV`, `PROMPT_COMMAND`, `LD_PRELOAD`, `JAVA_TOOL_OPTIONS=-javaagent:…` and so on.
 *
 * A scope import (`*`, and the default of *New Terminal Tab with Secrets*) passes every key of an environment, so whoever can
 * write to that environment chooses these too, and with them code that runs on the developer's machine on the next launch or
 * terminal. [EnvResolution] leaves them out of scope imports with a warning by name. They still work when named explicitly
 * (`NODE_OPTIONS=infisical://NODE_OPTIONS`, typed by the user) or when listed in Settings › Tools › EnvBridge (*Allow from
 * scope imports*).
 *
 * Names are compared case-insensitively: Windows environment names are, and npm reads `npm_config_*` in any case.
 */
object SteeringVariables {
    private val NAMES = setOf(
        // Shells
        "BASH_ENV", "ENV", "PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS4", "SHELLOPTS", "BASHOPTS", "IFS", "ZDOTDIR", "CDPATH",
        "PATH", "HISTFILE",
        // Dynamic loader
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GCONV_PATH",
        // Node.js, Electron, npm
        "NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE", "ELECTRON_RUN_AS_NODE",
        // Python, Perl, Ruby, PHP
        "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB",
        "RUBYOPT", "RUBYLIB", "PHPRC", "PHP_INI_SCAN_DIR",
        // JVM, .NET
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "DOTNET_STARTUP_HOOKS",
        "CORECLR_ENABLE_PROFILING", "CORECLR_PROFILER", "CORECLR_PROFILER_PATH", "COR_ENABLE_PROFILING", "COR_PROFILER",
        "COR_PROFILER_PATH",
        // Git, SSH and the programs tools start for you
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_EDITOR",
        "GIT_PAGER", "GIT_TEMPLATE_DIR", "SSH_ASKPASS", "EDITOR", "VISUAL", "PAGER", "LESSOPEN", "LESSCLOSE", "BROWSER",
    )

    private val PREFIXES = listOf(
        "LD_", // every loader option
        "DYLD_", // macOS loader
        "BASH_FUNC_", // exported shell functions
        "GIT_CONFIG", // GIT_CONFIG, GIT_CONFIG_GLOBAL, GIT_CONFIG_COUNT/KEY_n/VALUE_n set any option, core.fsmonitor too
        "NPM_CONFIG_", // npm_config_node_options, npm_config_script_shell
    )

    /** Whether [name] makes a process or shell run code or load libraries (see the class). */
    fun isSteering(name: String): Boolean {
        val upper = name.uppercase()
        return upper in NAMES || PREFIXES.any { upper.startsWith(it) }
    }

    /** The allow-list setting as typed (comma, space or line separated) to a set to pass to [EnvResolution.resolve]. */
    fun parseAllowed(text: String?): Set<String> =
        text.orEmpty().split(',', ' ', '\n', ';').map { it.trim().uppercase() }.filterTo(LinkedHashSet()) { it.isNotEmpty() }
}
