package cz.xprees.secrets.ui.actions

import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAwareAction
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.DotEnvSyncSource
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.DotEnvMove
import cz.xprees.secrets.ui.secrets.SyncToCloudflareDialog

/**
 * *Sync to Cloudflare…* on a `.env` file (editor and project view context menus; not on templates or defaults files): pushes its
 * values (references resolved when the sync runs) into a Cloudflare Secrets Store or Worker, see [SyncToCloudflareDialog].
 * Shown only when a Cloudflare connection exists.
 */
class SyncDotEnvToCloudflareAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        e.presentation.isEnabledAndVisible = e.project != null && file != null && !file.isDirectory && DotEnvMove.canMove(file.name) &&
            SecretsAppSettings.getInstance().connections.any { it.providerId == CloudflareProvider.ID }
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { DotEnvMove.canMove(it.name) } ?: return
        val document = FileDocumentManager.getInstance().getDocument(file) ?: return
        SyncToCloudflareDialog(project, DotEnvSyncSource(project, file.name) { ReadAction.compute<String, RuntimeException> { document.text } }).show()
    }
}
