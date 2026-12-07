package cz.xprees.secrets.ui.actions

import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.editor.DotEnvMove
import cz.xprees.secrets.run.SecretsNotifications
import cz.xprees.secrets.ui.secrets.MoveDotEnvDialog

/**
 * *Move File to Secret Manager…* on a `.env` file (editor and project view context menus; not on templates such as
 * `.env.example`): previews and moves every plaintext value to the bound project, see [DotEnvMove] and [MoveDotEnvDialog].
 * Disabled while *Read-only* is on or when the bound provider can't write.
 */
class MoveDotEnvToSecretManagerAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        val project = e.project
        val visible = project != null && file != null && !file.isDirectory && DotEnvMove.canMove(file.name)
        e.presentation.isVisible = visible
        e.presentation.isEnabled = visible && KeysIndex.getInstance(project!!).current()?.let { SecretsService.getInstance().writesAllowed(it.providerId) } == true
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { DotEnvMove.canMove(it.name) } ?: return
        open(project, file)
    }

    companion object {
        fun open(project: Project, file: VirtualFile) {
            val document = FileDocumentManager.getInstance().getDocument(file) ?: return
            val snapshot = KeysIndex.getInstance(project).current()
            val provider = snapshot?.let { SecretProvider.byId(it.providerId) }
            val binding = provider?.let { SecretBindingService.getInstance(project).bindingOrNull(it) }
            val projectId = binding?.projectId
            if (snapshot == null || binding == null || projectId == null) {
                SecretsNotifications.error(project, SecretsBundle.message("dotenv.move.action"), SecretsBundle.message("dotenv.move.not.bound"))
                return
            }
            DotEnvMove.refusal(binding.connection)?.let {
                SecretsNotifications.error(project, SecretsBundle.message("dotenv.move.action"), it)
                return
            }
            DotEnvMove.fileRefusal(project, document)?.let {
                SecretsNotifications.error(project, SecretsBundle.message("dotenv.move.action"), it)
                return
            }
            val candidates = DotEnvMove.candidates(project, document.text)
            if (candidates.isEmpty()) {
                SecretsNotifications.info(project, SecretsBundle.message("dotenv.move.nothing", file.name))
                return
            }
            val environments = snapshot.environmentNames
            val environment = DotEnvMove.environmentForFile(file.name, environments, ProjectSecretsSettings.getInstance(project).envFileNames()) ?: binding.environment
            MoveDotEnvDialog(project, file.name, document, binding.connection, projectId, environments, environment, binding.path, candidates).show()
        }
    }
}
