package cz.xprees.secrets.core.resolve

import com.intellij.openapi.project.Project
import cz.xprees.secrets.core.settings.ProjectSecretsSettings

import cz.xprees.secrets.core.settings.SecretsAppSettings

/**
 * Production environments: they are marked (status bar, environment pickers) and, unless turned off in the settings, ask for a
 * confirmation before secrets from them reach a process or a terminal, and before secrets in them are created or changed.
 * An environment is production when it matches the name pattern of the settings (default `prod*, production*, prd*, live*` —
 * `prd` is Doppler's production config) **or** is in the project's own list (picked in its settings), for teams whose
 * environments are named differently. The project list only ever adds environments: it can't take one off the pattern, so
 * project state can't switch the guard off.
 *
 * The pattern is matched against the whole name and against each of its tokens (the name split on `- _ . : /`), so suffix names
 * such as `api-production` or `worker:api-prod` (which the Wrangler model builds as `<name>-<env>`) are caught, while a token
 * is still matched whole: `preprod` is one token and does not match `prod*`.
 */
object ProdGuard {
    /** Whether [environment] is a production environment for [project]. */
    fun isProduction(project: Project?, environment: String): Boolean {
        val picked = project?.takeIf { !it.isDisposed }?.let { ProjectSecretsSettings.getInstance(it).productionEnvironments() }.orEmpty()
        if (environment in picked) return true
        // Environments named `kind:name` (Cloudflare's `worker:api-prod`, `store:…`) match by their name and its tokens too
        return matches(environment)
    }

    /** Whether using or changing secrets of [environment] needs a confirmation (production, and the guard is on). */
    fun needsConfirmation(project: Project?, environment: String): Boolean =
        SecretsAppSettings.getInstance().state.prodGuardEnabled && isProduction(project, environment)

    /** Whether [environment] (whole, or any of its [tokens]) matches one of the comma-separated globs of [pattern]. */
    fun matches(environment: String, pattern: String = SecretsAppSettings.getInstance().state.prodGuardPattern.orEmpty()): Boolean {
        val globs = pattern.split(',').map(String::trim).filter(String::isNotEmpty).map(::globToRegex)
        if (globs.isEmpty()) return false
        val candidates = listOf(environment) + tokens(environment)
        return globs.any { glob -> candidates.any(glob::matches) }
    }

    /** The tokens of [environment]: its parts between `-`, `_`, `.`, `:` and `/` (empty parts dropped). */
    fun tokens(environment: String): List<String> = environment.split(SEPARATORS).filter(String::isNotEmpty)

    private val SEPARATORS = Regex("[-_.:/]")

    private fun globToRegex(glob: String): Regex = Regex(
        buildString {
            for (c in glob) {
                when (c) {
                    '*' -> append(".*")
                    '?' -> append('.')
                    else -> append(Regex.escape(c.toString()))
                }
            }
        },
        RegexOption.IGNORE_CASE,
    )
}
