package cz.xprees.secrets.editor

import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.popup.JBPopup
import com.intellij.openapi.ui.popup.JBPopupFactory
import com.intellij.ui.dsl.listCellRenderer.textListCellRenderer
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretOrigin
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.run.SecretsNotifications

/**
 * Chooses a secret of the bound environment and gives back its reference: every folder (root and subfolders) plus what the
 * root sees through imports, keys whose name matches [name] first. Shared by *Bind to Secret…* in `.env` files and the "…"
 * buttons of the data source authentication fields. Only names and comments are listed, never values.
 */
object SecretKeyPicker {
    /** Why nothing can be picked, or null when a project is bound and its keys are known. */
    fun unavailableReason(project: Project): String? {
        val snapshot = KeysIndex.getInstance(project).current() ?: return SecretsBundle.message("picker.unavailable")
        val provider = SecretProvider.byId(snapshot.providerId) ?: return SecretsBundle.message("picker.unavailable")
        return if (SecretBindingService.getInstance(project).bindingOrNull(provider)?.projectId == null) SecretsBundle.message("picker.unavailable") else null
    }

    /**
     * Loads the keys in the background, then shows the chooser with [show]; [onChosen] gets the reference as the bound
     * provider writes it. [snapshot] defaults to the project's keys index (a `.env` file passes its own, which can read
     * another environment).
     */
    fun choose(
        project: Project,
        name: String,
        show: (JBPopup) -> Unit,
        snapshot: KeysIndex.Snapshot? = KeysIndex.getInstance(project).current(),
        onChosen: (reference: String) -> Unit,
    ) {
        val bound = snapshot ?: return notAvailable(project)
        val provider = SecretProvider.byId(bound.providerId) ?: return notAvailable(project)
        val binding = SecretBindingService.getInstance(project).bindingOrNull(provider) ?: return notAvailable(project)
        val projectId = binding.projectId ?: return notAvailable(project)

        object : Task.Backgroundable(project, SecretsBundle.message("dotenv.bind.loading"), true) {
            private var choices: List<DotEnvLines.KeyChoice> = emptyList()

            override fun run(indicator: ProgressIndicator) {
                val everywhere = SecretsService.getInstance()
                    .secrets(binding.connection, SecretScope(projectId, bound.boundEnvironment, "/", recursive = true))
                    .filter { it.origin != SecretOrigin.IMPORTED }
                    .map { DotEnvLines.KeyChoice(it.key, it.path, it.comment) }
                // The root as a bare reference reads it (imports included)
                val root = bound.boundKeys.values.map { DotEnvLines.KeyChoice(it.key, "/", it.comment) }
                choices = DotEnvLines.rankChoices(name, "/", (root + everywhere).distinctBy { it.key to it.path })
            }

            override fun onSuccess() {
                if (choices.isEmpty()) {
                    SecretsNotifications.info(project, SecretsBundle.message("picker.empty", bound.boundEnvironment))
                    return
                }
                show(
                    JBPopupFactory.getInstance().createPopupChooserBuilder(choices)
                        .setTitle(SecretsBundle.message("picker.title", bound.boundEnvironment, SecretsBundle.message("dotenv.bind.all.folders")))
                        .setRenderer(textListCellRenderer { choice ->
                            val comment = choice?.comment?.lines()?.firstOrNull()?.takeIf { it.isNotBlank() }?.let { "  —  $it" }.orEmpty()
                            choice?.let { "${it.key}    ${it.path}$comment" }
                        })
                        .setNamerForFiltering { "${it.key} ${it.path}" }
                        .setItemChosenCallback { choice -> onChosen(bound.reference(choice.key, choice.path)) }
                        .createPopup(),
                )
            }

            override fun onThrowable(error: Throwable) {
                SecretsNotifications.error(project, SecretsBundle.message("dotenv.bind.failed"), error.message.orEmpty())
            }
        }.queue()
    }

    private fun notAvailable(project: Project) = SecretsNotifications.info(project, SecretsBundle.message("picker.unavailable"))
}
