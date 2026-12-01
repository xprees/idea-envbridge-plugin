package cz.xprees.secrets.ui.actions

import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.vfs.VirtualFile
import cz.xprees.secrets.core.resolve.DotEnvComparison
import cz.xprees.secrets.ui.toolwindow.CompareEnvFilesDialog

/**
 * *Compare .env Files…*: on a `.env` file or a directory with `.env` files (context menus), and in the Secrets tool window next
 * to *Compare Environments…*, where it compares the directory of the `.env` file open in the editor, else the project's root.
 */
class CompareEnvFilesAction : DumbAwareAction(AllIcons.Actions.Diff) {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        val project = e.project
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        e.presentation.isEnabledAndVisible = when {
            project == null -> false
            // Context menus: only where there is something to compare
            ActionPlaces.isPopupPlace(e.place) -> file != null && (if (file.isDirectory) hasEnvFiles(file) else DotEnvComparison.isEnvFile(file.name))
            else -> true
        }
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val directory = e.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { it.isDirectory || DotEnvComparison.isEnvFile(it.name) }?.let(CompareEnvFilesDialog::directoryOf)
            ?: defaultDirectory(project)
            ?: return
        CompareEnvFilesDialog(project, directory).show()
    }

    private fun hasEnvFiles(directory: VirtualFile) = directory.children.orEmpty().any { !it.isDirectory && DotEnvComparison.isEnvFile(it.name) }

    /** The directory of the `.env` file in the editor, else the project's root. */
    private fun defaultDirectory(project: Project): VirtualFile? =
        FileEditorManager.getInstance(project).selectedFiles.firstOrNull { DotEnvComparison.isEnvFile(it.name) }?.parent ?: project.guessProjectDir()
}
