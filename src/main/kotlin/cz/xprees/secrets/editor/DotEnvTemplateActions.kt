package cz.xprees.secrets.editor

import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.ui.dsl.builder.bind
import com.intellij.ui.dsl.builder.panel
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.io.UnsafeProjectFileException
import cz.xprees.secrets.core.resolve.DotEnvTemplates
import cz.xprees.secrets.core.resolve.EnvNames
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.run.SecretsNotifications
import javax.swing.JComponent

/**
 * *Update .env.example*: adds the keys of the `.env` files of a directory and of the bound environment's secrets to the
 * directory's template ([DotEnvTemplateFiles.updateTemplate]), creating `.env.example` when there is none. Values stay blank, and
 * nothing already in the template is changed or removed. The directory is the one of the `.env` file in the context (editor,
 * project view), else the project's.
 */
class UpdateDotEnvTemplateAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        val project = e.project
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        val dotEnv = file != null && !file.isDirectory && DotEnvLines.isDotEnv(file.name)
        // In context menus only on .env files; in the Tools menu always (the project directory)
        val contextMenu = e.place == ActionPlaces.EDITOR_POPUP || e.place == ActionPlaces.PROJECT_VIEW_POPUP
        e.presentation.isEnabledAndVisible = project != null && (dotEnv || !contextMenu)
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val directory = directory(project, e.getData(CommonDataKeys.VIRTUAL_FILE)) ?: return
        val secretKeys = KeysIndex.getInstance(project).current()?.boundKeys?.keys.orEmpty()
        val update = try {
            DotEnvTemplateFiles.updateTemplate(project, directory, secretKeys)
        } catch (e: UnsafeProjectFileException) {
            SecretsNotifications.error(project, SecretsBundle.message("safe.files.refused.title", DotEnvTemplates.DEFAULT_NAME), e.message.orEmpty())
            return
        }
        FileEditorManager.getInstance(project).openFile(update.template, true)
        val message = if (update.added.isEmpty()) {
            SecretsBundle.message("template.update.none", update.template.name)
        } else {
            SecretsBundle.message("template.update.done", update.template.name, update.added.size, update.added.joinToString(", "))
        }
        SecretsNotifications.info(project, message)
        if (update.skipped.isNotEmpty()) {
            SecretsNotifications.launchWarnings(
                project, update.template.name,
                listOf(SecretsBundle.message("template.update.skipped.names", EnvNames.displayAll(update.skipped))),
            )
        }
    }

    companion object {
        fun directory(project: Project, file: VirtualFile?): VirtualFile? = when {
            file == null -> project.guessProjectDir()
            file.isDirectory -> file
            DotEnvLines.isDotEnv(file.name) -> file.parent
            else -> project.guessProjectDir()
        }
    }
}

/**
 * *Create .env from Template…* on a template: asks for the file to create (`.env` or `.env.local`), asks again before replacing an
 * existing one, then writes it with every key that is a secret of the bound environment bound to it with a comment and the
 * template's placeholders elsewhere ([DotEnvTemplateFiles.createFromTemplate]). Never writes a secret's value.
 */
class CreateDotEnvFromTemplateAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        e.presentation.isEnabledAndVisible = e.project != null && file != null && !file.isDirectory && DotEnvLines.isTemplate(file.name)
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val template = e.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { DotEnvLines.isTemplate(it.name) } ?: return
        val dialog = TargetDialog(project, template.name)
        if (!dialog.showAndGet()) return
        val target = dialog.target
        val file = create(project, template, target) {
            Messages.showYesNoDialog(
                project,
                SecretsBundle.message("template.create.exists", target),
                SecretsBundle.message("template.create.title"),
                SecretsBundle.message("template.create.replace"),
                Messages.getCancelButton(),
                Messages.getWarningIcon(),
            ) == Messages.YES
        } ?: return
        FileEditorManager.getInstance(project).openFile(file, true)
    }

    /** Which file to create. */
    private class TargetDialog(project: Project, private val templateName: String) : DialogWrapper(project) {
        var target: String = TARGETS.first()

        init {
            title = SecretsBundle.message("template.create.title")
            init()
        }

        override fun createCenterPanel(): JComponent = panel {
            row { label(SecretsBundle.message("template.create.prompt", templateName)) }
            buttonsGroup {
                TARGETS.forEach { name -> row { radioButton(name, name) } }
            }.bind({ target }, { target = it })
            row { comment(SecretsBundle.message("template.create.comment")) }
        }
    }

    companion object {
        /** The files offered, the first one preselected. */
        val TARGETS = listOf(".env", ".env.local")

        /**
         * Creates [target] next to [template] from it; when [target] exists, only if [confirmReplace] says so. Null when nothing
         * was written. Refuses, with an error notification and before asking anything, when the template or [target] is a
         * symbolic link or outside the project ([DotEnvTemplateFiles.unsafe]).
         */
        fun create(project: Project, template: VirtualFile, target: String, confirmReplace: () -> Boolean): VirtualFile? {
            DotEnvTemplateFiles.unsafe(project, template, target)?.let { problem ->
                SecretsNotifications.error(project, SecretsBundle.message("safe.files.refused.title", target), problem)
                return null
            }
            if (template.parent.findChild(target) != null && !confirmReplace()) return null
            val (file, bound) = DotEnvTemplateFiles.createFromTemplate(project, template, target)
            SecretsNotifications.info(project, SecretsBundle.message("template.create.done", file.name, template.name, bound.size))
            return file
        }
    }
}
