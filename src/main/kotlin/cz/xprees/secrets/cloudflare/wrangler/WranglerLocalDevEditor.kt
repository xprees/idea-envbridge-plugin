package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.codeInsight.intention.preview.IntentionPreviewInfo
import com.intellij.codeInspection.InspectionManager
import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.LocalQuickFix
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.PsiFile
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.editor.DotEnvTemplateFiles
import cz.xprees.secrets.ui.secrets.FillDevVarsDialog
import cz.xprees.secrets.ui.secrets.SeedLocalSecretsStoreDialog

/**
 * A `secrets.required` name that the `.dev.vars` file `wrangler dev` reads for that environment (`.dev.vars.<env>`, else
 * `.dev.vars`, next to the Wrangler file) doesn't have: the local Worker won't get it (Wrangler only warns at start). Quiet without
 * a `.dev.vars` file, since Wrangler then also reads `.env` files and the process environment, which EnvBridge fills at launch.
 * Local only: no connection or request involved. Quick-fix: *Fill .dev.vars from Secret Manager…*.
 */
class WranglerDevVarsInspection : LocalInspectionTool() {
    override fun checkFile(file: PsiFile, manager: InspectionManager, isOnTheFly: Boolean): Array<ProblemDescriptor>? {
        if (!WranglerModel.isWranglerFile(file.name)) return null
        val model = WranglerModel.of(file) ?: return null
        val directory = file.originalFile.virtualFile?.parent ?: return null
        val problems = mutableListOf<ProblemDescriptor>()
        for (worker in model.workers) {
            if (worker.required.isEmpty()) continue
            val devVars = devVarsFile(directory, worker.env) ?: continue
            val names = DotEnvTemplateFiles.text(devVars)?.let { runCatching { DotEnv.parse(it).keys }.getOrNull() } ?: continue
            for (item in worker.required) {
                if (item.value.isBlank() || item.value in names || item.valueRange.isEmpty) continue
                problems += manager.createProblemDescriptor(
                    item.element, item.valueRange, SecretsBundle.message("wrangler.devvars.missing", item.value, devVars.name),
                    ProblemHighlightType.GENERIC_ERROR_OR_WARNING, isOnTheFly, FillDevVarsFix(worker.env),
                )
            }
        }
        return problems.toTypedArray()
    }

    companion object {
        /** The `.dev.vars` file Wrangler reads in [directory] for [env] (`.dev.vars.<env>` first), or null. */
        fun devVarsFile(directory: VirtualFile, env: String?): VirtualFile? =
            listOfNotNull(WranglerLocalDev.safeEnv(env)?.let { "${WranglerLocalDev.DEV_VARS}.$it" }, WranglerLocalDev.DEV_VARS)
                .firstNotNullOfOrNull { directory.findChild(it)?.takeIf { f -> !f.isDirectory } }
    }
}

/** *Fill .dev.vars from Secret Manager…* for the Wrangler environment [env] of the file the problem is in. */
class FillDevVarsFix(private val env: String?) : LocalQuickFix {
    override fun getFamilyName(): String = SecretsBundle.message("devvars.action")

    override fun startInWriteAction(): Boolean = false

    override fun generatePreview(project: Project, previewDescriptor: ProblemDescriptor) = IntentionPreviewInfo.EMPTY

    override fun applyFix(project: Project, descriptor: ProblemDescriptor) {
        val file = descriptor.psiElement?.containingFile?.originalFile?.virtualFile ?: return
        FillDevVarsDialog.open(project, file, env)
    }
}

/** The Wrangler file of the event: the file itself, or the one next to a `.dev.vars` file. */
private fun wranglerFileOf(e: AnActionEvent, allowDevVars: Boolean): VirtualFile? {
    val file = e.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf { !it.isDirectory } ?: return null
    if (WranglerModel.isWranglerFile(file.name)) return file
    if (!allowDevVars || !WranglerLocalDev.isDevVars(file.name)) return null
    return listOf("wrangler.json", "wrangler.jsonc", "wrangler.toml").firstNotNullOfOrNull { file.parent?.findChild(it) }
}

/** *Fill .dev.vars from Secret Manager…* on a Wrangler file (or a `.dev.vars` file next to one), see [FillDevVarsDialog]. */
class FillDevVarsAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null && wranglerFileOf(e, allowDevVars = true) != null
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        FillDevVarsDialog.open(project, wranglerFileOf(e, allowDevVars = true) ?: return)
    }
}

/** *Seed Local Secrets Store…* on a Wrangler file, see [SeedLocalSecretsStoreDialog]. */
class SeedLocalSecretsStoreAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null && wranglerFileOf(e, allowDevVars = false) != null
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        SeedLocalSecretsStoreDialog.open(project, wranglerFileOf(e, allowDevVars = false) ?: return)
    }
}
