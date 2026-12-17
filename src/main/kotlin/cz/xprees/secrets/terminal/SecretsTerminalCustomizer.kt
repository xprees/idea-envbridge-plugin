package cz.xprees.secrets.terminal

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.project.Project
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.ProjectTrust
import cz.xprees.secrets.core.resolve.UntrustedProjectException
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.run.SecretsNotifications
import org.jetbrains.plugins.terminal.startup.MutableShellExecOptions
import org.jetbrains.plugins.terminal.startup.ShellExecOptionsCustomizer

/**
 * Puts secrets into the environment of new terminal tabs: a tab opened with *New Terminal Tab with Secrets* gets what that
 * action fetched; other tabs get the project's terminal references when enabled for the project (Settings › Tools ›
 * EnvBridge › This Project › Terminal). Fetched when the tab opens; a failure is reported and the tab opens without them.
 * Tabs of a project that isn't trusted get nothing, as the IDE gives them no project environment either.
 */
class SecretsTerminalCustomizer : ShellExecOptionsCustomizer {

    override fun customizeExecOptions(project: Project, shellExecOptions: MutableShellExecOptions) {
        environmentForNewTab(project).forEach(shellExecOptions::setEnvironmentVariable)
    }

    companion object {
        /**
         * What a new terminal tab of [project] gets: the offer of *New Terminal Tab with Secrets*, else the project's terminal
         * references when enabled, resolved now. Nothing at all in a project that isn't trusted ([ProjectTrust]): opening a tab is
         * automatic, so that is said nowhere but the debug log. A failure is reported and the tab gets nothing.
         */
        fun environmentForNewTab(project: Project): Map<String, String> {
            // Only this project's offer (another project's shell never gets it); taken in any case, so it can't wait for a later tab
            val offered = TerminalSecretsHandoff.take(project)
            if (!ProjectTrust.allowsBackground(project, "terminal secrets")) return emptyMap()
            if (offered != null) return offered
            val state = ProjectSecretsSettings.getInstance(project).state
            if (!state.terminalEnabled) return emptyMap()
            val resolver = LaunchSecretResolver.getInstance(project)
            return try {
                // The configured references, else every secret of the bound environment for the bound provider
                val references = parse(TerminalSecrets.references(project))
                if (references.isEmpty()) return emptyMap()
                // Never block the UI thread on the network: there, only cached values can be used
                val onEdt = ApplicationManager.getApplication().isDispatchThread
                // Scope-import labels are not part of the result; everything in it goes to the shell
                resolver.resolve(resolver.plan(references), fresh = !onEdt).environment
            } catch (_: UntrustedProjectException) {
                emptyMap()
            } catch (e: SecretProviderException) {
                SecretsNotifications.error(project, SecretsBundle.message("terminal.failed"), e.message.orEmpty())
                emptyMap()
            }
        }

        /**
         * One entry per line: `NAME=infisical://…` for a single variable, or a bare scope import (a reference whose last
         * segment is `*`, or `**` with subfolders). Blank lines and `#` comments are ignored.
         */
        fun parse(text: String): Map<String, String> {
            val result = LinkedHashMap<String, String>()
            text.lines().map(String::trim).filter { it.isNotEmpty() && !it.startsWith('#') }.forEachIndexed { index, line ->
                val schemeAt = line.indexOf("://")
                val eq = line.indexOf('=')
                if (eq in 1 until schemeAt) {
                    result[line.substring(0, eq).trim()] = line.substring(eq + 1).trim()
                } else {
                    result["__SECRETS_TERMINAL_SCOPE_$index"] = line
                }
            }
            return result
        }
    }
}
