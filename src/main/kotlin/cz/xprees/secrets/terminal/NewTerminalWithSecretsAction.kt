package cz.xprees.secrets.terminal

import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.invokeLater
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.terminal.frontend.toolwindow.TerminalToolWindowTabsManager
import com.intellij.util.concurrency.AppExecutorUtil
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.ProjectTrust
import cz.xprees.secrets.core.resolve.UntrustedProjectException
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.run.SecretsNotifications
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Opens a terminal tab whose shell (any shell: PowerShell, cmd, bash, zsh, …) starts with secrets in its environment, without
 * turning the terminal integration on for every tab. A running shell's environment can't be changed from outside, so this is
 * how a shell gets secrets: they are fetched first, then handed to the next tab the terminal starts.
 *
 * What the tab gets: the project's terminal references (Settings › Tools › EnvBridge › This Project) or, when none are set,
 * every secret of the bound environment, written for the bound provider ([TerminalSecrets.references]).
 */
class NewTerminalWithSecretsAction : DumbAwareAction(AllIcons.Nodes.Padlock) {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project != null
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        TerminalSecrets.fetch(project) { resolved ->
            fun failed() = SecretsNotifications.error(project, SecretsBundle.message("terminal.open.failed"), "")
            val summary = resolved.summary()
            // Success is told once the tab's shell took the offer (the tab exists then), not when the tab was asked for
            val token = TerminalSecretsHandoff.offer(
                project,
                resolved.environment,
                onTaken = { summary?.let { invokeLater { SecretsNotifications.info(project, SecretsBundle.message("terminal.opened"), it) } } },
                onExpired = { invokeLater { if (!project.isDisposed) failed() } },
            )
            openTab(project) { opened ->
                // Nothing will take the offer: withdraw it, so a tab opened later doesn't get the secrets
                if (!opened && TerminalSecretsHandoff.withdraw(project, token)) failed()
            }
        }
    }

    /**
     * Asks for a terminal tab; [onResult] gets false when none could be opened. True only means the tab was asked for: the
     * secrets are handed over when its shell starts ([TerminalSecretsHandoff]).
     */
    private fun openTab(project: Project, onResult: (Boolean) -> Unit) {
        val toolWindow = ToolWindowManager.getInstance(project).getToolWindow(TERMINAL_TOOL_WINDOW_ID)
        val newTab = ActionManager.getInstance().getAction(NEW_TAB_ACTION_ID)
        if (toolWindow != null && newTab != null) {
            toolWindow.activate {
                ActionManager.getInstance().tryToExecute(newTab, null, toolWindow.component, ActionPlaceName, true)
                    .doWhenDone { onResult(true) }
                    .doWhenRejected(Runnable { onResult(false) })
            }
        } else {
            // What the terminal's own New Tab action does (it replaces the deprecated TerminalToolWindowManager.createNewSession()).
            // The shell still starts through SecretsTerminalCustomizer, which takes the offer.
            try {
                @Suppress("UnstableApiUsage")
                TerminalToolWindowTabsManager.getInstance(project).createTabBuilder().requestFocus(true).createTab()
                onResult(true)
            } catch (e: NoClassDefFoundError) {
                // The terminal's frontend module isn't loaded here (e.g. the backend of a remote development session)
                LOG.warn("Could not open a terminal tab", e)
                onResult(false)
            }
        }
    }

    private companion object {
        val LOG = logger<NewTerminalWithSecretsAction>()
        const val TERMINAL_TOOL_WINDOW_ID = "Terminal"
        const val NEW_TAB_ACTION_ID = "Terminal.NewTab"
        const val ActionPlaceName = "EnvBridge.NewTerminalWithSecrets"
    }
}

/**
 * Hands resolved variables to the next terminal tab that starts in the same project (see [SecretsTerminalCustomizer]). An
 * offer belongs to one [Project]: a shell starting in another project's terminal never gets it. It is taken once, and is
 * withdrawn when it expires (a tab opened much later never gets it) or when the tab could not be opened. Each offer has its
 * own one-time token, so withdrawing an old offer never removes a newer one.
 */
object TerminalSecretsHandoff {
    private const val TTL_MS = 30_000L

    /** How long an offer waits for its tab (tests shorten it). */
    @Volatile
    var ttlMs: Long = TTL_MS

    private class Offer(val token: String, val environment: Map<String, String>, val expiresAt: Long, val onTaken: () -> Unit, val onExpired: () -> Unit)

    private fun Offer.expired() = runCatching { onExpired() }.onFailure { LOG.warn("Expired terminal offer", it) }

    private val pending = ConcurrentHashMap<Project, Offer>()
    private val random = SecureRandom()

    /**
     * Offers [environment] to the next terminal tab of [project], replacing an earlier offer of the project. [onTaken] runs when
     * a tab's shell took it (the tab exists then), [onExpired] when no tab took it in time. Returns the offer's token.
     */
    fun offer(project: Project, environment: Map<String, String>, onTaken: () -> Unit = {}, onExpired: () -> Unit = {}): String {
        val token = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        val ttl = ttlMs
        val offer = Offer(token, environment, System.currentTimeMillis() + ttl, onTaken, onExpired)
        pending[project] = offer
        AppExecutorUtil.getAppScheduledExecutorService().schedule({ if (pending.remove(project, offer)) offer.expired() }, ttl, TimeUnit.MILLISECONDS)
        return token
    }

    /** [project]'s offered variables, once; null when nothing is offered there or the offer expired. */
    fun take(project: Project): Map<String, String>? {
        val offer = pending.remove(project) ?: return null
        if (offer.expiresAt < System.currentTimeMillis()) return null.also { offer.expired() }
        runCatching { offer.onTaken() }.onFailure { LOG.warn("Taken terminal offer", it) }
        return offer.environment
    }

    /** Withdraws [project]'s offer if it is still the one of [token]; true when it was withdrawn. */
    fun withdraw(project: Project, token: String): Boolean {
        val offer = pending[project] ?: return false
        return offer.token == token && pending.remove(project, offer)
    }

    /** Forgets every offer (tests). */
    fun clear() = pending.clear()

    private val LOG = logger<TerminalSecretsHandoff>()
}

/** Fetching what terminals get, shared by the terminal actions. */
object TerminalSecrets {
    /**
     * Resolves the project's terminal references (or, when none are set, every secret of the bound environment) in the background,
     * asks before production-like environments, reports warnings and hands the result to [then] on the EDT. In a project that
     * isn't trusted ([ProjectTrust]) nothing is fetched and the user is told to trust it first.
     */
    fun fetch(project: Project, then: (EnvResolution.Result) -> Unit) {
        if (!ProjectTrust.isTrusted(project)) {
            SecretsNotifications.untrusted(project)
            return
        }
        object : Task.Backgroundable(project, SecretsBundle.message("terminal.fetching"), true) {
            private var result: EnvResolution.Result? = null

            override fun run(indicator: ProgressIndicator) {
                indicator.isIndeterminate = true
                // The default references depend on the binding, which may read the provider's project file: off the EDT
                val resolver = LaunchSecretResolver.getInstance(project)
                result = resolver.resolve(resolver.plan(SecretsTerminalCustomizer.parse(references(project))))
            }

            override fun onSuccess() {
                val resolved = result ?: return
                val guarded = resolved.environments.filter { ProdGuard.needsConfirmation(project, it) }
                if (guarded.isNotEmpty() && Messages.showYesNoDialog(
                        project,
                        SecretsBundle.message("prod.guard.message", SecretsBundle.message("terminal.tab.name"), guarded.joinToString()),
                        SecretsBundle.message("prod.guard.title"),
                        SecretsBundle.message("prod.guard.run"),
                        Messages.getCancelButton(),
                        Messages.getWarningIcon(),
                    ) != Messages.YES
                ) return
                if (resolved.warnings.isNotEmpty()) {
                    SecretsNotifications.launchWarnings(project, SecretsBundle.message("terminal.tab.name"), resolved.warnings)
                }
                then(resolved)
            }

            override fun onThrowable(error: Throwable) {
                if ((error as? SecretProviderException)?.kind == SecretProviderException.Kind.CANCELLED) return
                if (error is UntrustedProjectException) return SecretsNotifications.untrusted(project)
                SecretsNotifications.error(project, SecretsBundle.message("terminal.failed"), error.message.orEmpty())
            }
        }.queue()
    }

    /**
     * What terminals get: the project's terminal references when set (kept as they are, whatever is bound), else every secret
     * of the bound environment for the bound provider ([SecretBindingService.boundScopeImport]). May read the provider's project
     * file: call off the EDT.
     */
    fun references(project: Project): String =
        ProjectSecretsSettings.getInstance(project).state.terminalReferences?.takeIf { it.isNotBlank() }
            ?: SecretBindingService.getInstance(project).boundScopeImport()
}
