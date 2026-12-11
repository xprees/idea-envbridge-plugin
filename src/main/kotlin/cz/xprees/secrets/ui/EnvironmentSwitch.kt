package cz.xprees.secrets.ui

import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings

/**
 * Changing which environment the project is bound to (what references, run configurations and terminals read), shared by the
 * status bar switcher and the tool window, so both ask the same questions: a production environment (see [ProdGuard]) is
 * confirmed first, and binding to another project or connection is always confirmed. The binding is the IDE's own
 * ([ProjectSecretsSettings], kept in the product workspace file); a project file (`.infisical.yaml`) is never written.
 */
object EnvironmentSwitch {
    /**
     * Switches the environment of the bound project to [environment] (null: back to the project file's or the default one),
     * after a confirmation when it is a production environment. On the EDT. Returns whether the binding changed.
     */
    fun switchEnvironment(project: Project, environment: String?): Boolean {
        if (environment != null && !confirmProduction(project, environment)) return false
        ProjectSecretsSettings.getInstance(project).update { this.environment = environment }
        return true
    }

    /**
     * Binds the project to [environment] of [projectId] on [connection], asking first ("Bind this project to …?", with the
     * production warning where it applies). The folder is reset: it belonged to the previous project. On the EDT. Returns whether
     * the binding changed.
     */
    fun bind(project: Project, connection: SecretConnection, projectId: String, projectName: String, environment: String, environmentName: String): Boolean {
        val production = ProdGuard.needsConfirmation(project, environment)
        val message = SecretsBundle.message("switch.bind.message", projectName, environmentName) +
            if (production) "\n\n" + SecretsBundle.message("switch.bind.prod", environment) else ""
        val answer = Messages.showOkCancelDialog(
            project, message, SecretsBundle.message("switch.bind.title"), SecretsBundle.message("switch.bind.ok"), Messages.getCancelButton(),
            if (production) Messages.getWarningIcon() else Messages.getQuestionIcon(),
        )
        if (answer != Messages.OK) return false
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            this.projectId = projectId
            this.environment = environment
            path = null
        }
        return true
    }

    /** Whether using [environment] may go ahead: it isn't production, the guard is off, or the user confirmed. On the EDT. */
    fun confirmProduction(project: Project, environment: String): Boolean =
        !ProdGuard.needsConfirmation(project, environment) || Messages.showOkCancelDialog(
            project, SecretsBundle.message("switch.prod.message", environment), SecretsBundle.message("prod.guard.title"),
            SecretsBundle.message("switch.use"), Messages.getCancelButton(), Messages.getWarningIcon(),
        ) == Messages.OK

    /**
     * The binding the project uses (its bound provider's), when it is [projectId] on [connection]; else null. Reads the provider's
     * project file.
     */
    fun bindingOf(project: Project, connection: SecretConnection, projectId: String): SecretBindingService.Binding? {
        val bindings = SecretBindingService.getInstance(project)
        val provider = bindings.boundProvider()?.takeIf { it.id == connection.providerId } ?: return null
        return bindings.bindingOrNull(provider)?.takeIf { it.connection.id == connection.id && it.projectId == projectId }
    }

    /** Whether the project reads [environment] of [projectId] on [connection] now. */
    fun isBound(project: Project, connection: SecretConnection, projectId: String, environment: String): Boolean =
        bindingOf(project, connection, projectId)?.environment == environment

    /**
     * After the environment [oldSlug] of [projectId] on [connection] became [newSlug]: the IDE binding naming it, and the project's
     * own list of production environments, follow. A project file naming the old slug is left as it is (it is the user's). Returns
     * whether the binding was changed.
     */
    fun environmentRenamed(project: Project, connection: SecretConnection, projectId: String, oldSlug: String, newSlug: String): Boolean {
        if (oldSlug == newSlug || bindingOf(project, connection, projectId) == null) return false
        val settings = ProjectSecretsSettings.getInstance(project)
        val state = settings.state
        val bindingNamesIt = state.environment == oldSlug
        val production = settings.productionEnvironments()
        val productionNamesIt = oldSlug in production
        if (!bindingNamesIt && !productionNamesIt) return false
        settings.update {
            if (bindingNamesIt) environment = newSlug
            if (productionNamesIt) productionEnvironments = production.map { if (it == oldSlug) newSlug else it }.joinToString(", ")
        }
        return bindingNamesIt
    }

    /** Whether [connection]'s provider can be bound at all (a write-only one can't: nothing could be read from it). */
    fun bindable(connection: SecretConnection): Boolean = SecretProvider.byId(connection.providerId)?.readsValues != false
}
