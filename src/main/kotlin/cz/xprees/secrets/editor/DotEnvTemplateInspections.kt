package cz.xprees.secrets.editor

import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.LocalQuickFix
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.codeInspection.ProblemsHolder
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiDocumentManager
import com.intellij.psi.PsiElementVisitor
import com.intellij.psi.PsiFile
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.resolve.DotEnvTemplates
import cz.xprees.secrets.core.resolve.KeysIndex

/**
 * In a `.env` template (`.env.example`, …): **required** keys ([DotEnvTemplates.keys]: no value, or `@required`) that neither the
 * bound environment (a secret of that name) nor the `.env` files next to the template (a non-empty value or a binding) provide.
 * Without a loaded binding nothing is reported: the editor can't tell what the secret manager holds. The IDE's own environment
 * isn't consulted (it differs between machines); the launch check counts it.
 */
class DotEnvTemplateUnsetKeyInspection : LocalInspectionTool() {

    override fun buildVisitor(holder: ProblemsHolder, isOnTheFly: Boolean): PsiElementVisitor {
        if (!DotEnvLines.isTemplate(holder.file.name)) return PsiElementVisitor.EMPTY_VISITOR
        val snapshot = KeysIndex.getInstance(holder.project).current() ?: return PsiElementVisitor.EMPTY_VISITOR
        val directory = holder.file.originalFile.virtualFile?.parent ?: return PsiElementVisitor.EMPTY_VISITOR
        return object : PsiElementVisitor() {
            override fun visitFile(file: PsiFile) {
                val provided = DotEnvTemplateFiles.dotenvVariables(directory).filterValues { it.isNotEmpty() }.keys + snapshot.boundKeys.keys
                for (key in DotEnvTemplates.keys(file.text)) {
                    if (!key.required || key.name in provided) continue
                    holder.registerProblem(
                        file,
                        SecretsBundle.message("template.inspection.unset", key.name, snapshot.boundEnvironment, snapshot.path),
                        ProblemHighlightType.WEAK_WARNING,
                        TextRange(key.start, key.end),
                    )
                }
            }
        }
    }
}

/**
 * In a directory's template ([DotEnvTemplateFiles.template]): keys of the `.env` files next to it that it doesn't mention
 * ([DotEnvTemplates.mentionedKeys], commented-out keys count), so the next person to clone the project doesn't miss them. The fix
 * appends `KEY=`, never the value.
 */
class DotEnvTemplateOutdatedInspection : LocalInspectionTool() {

    override fun buildVisitor(holder: ProblemsHolder, isOnTheFly: Boolean): PsiElementVisitor {
        if (!DotEnvLines.isTemplate(holder.file.name)) return PsiElementVisitor.EMPTY_VISITOR
        val virtualFile = holder.file.originalFile.virtualFile ?: return PsiElementVisitor.EMPTY_VISITOR
        val directory = virtualFile.parent ?: return PsiElementVisitor.EMPTY_VISITOR
        // Several templates in one directory (.env.example and .env.sample): only the first one is kept up to date
        if (DotEnvTemplateFiles.template(directory) != virtualFile) return PsiElementVisitor.EMPTY_VISITOR
        return object : PsiElementVisitor() {
            override fun visitFile(file: PsiFile) {
                val text = file.text
                val missing = DotEnvTemplates.missing(text, DotEnvTemplateFiles.dotenvVariables(directory).keys)
                if (missing.isEmpty()) return
                val firstLine = text.indexOf('\n').let { if (it < 0) text.length else it }.let { if (it > 0 && text[it - 1] == '\r') it - 1 else it }
                for (key in missing) {
                    val message = SecretsBundle.message("template.inspection.outdated", key, file.name)
                    if (firstLine > 0) {
                        holder.registerProblem(file, message, ProblemHighlightType.WEAK_WARNING, TextRange(0, firstLine), AddKeyFix(key))
                    } else {
                        holder.registerProblem(file, message, ProblemHighlightType.WEAK_WARNING, AddKeyFix(key))
                    }
                }
            }
        }
    }

    /** Appends `KEY=` to the template (if it still doesn't mention it). */
    class AddKeyFix(private val key: String) : LocalQuickFix {
        override fun getFamilyName(): String = SecretsBundle.message("template.fix.add.family")

        override fun getName(): String = SecretsBundle.message("template.fix.add", key)

        override fun applyFix(project: Project, descriptor: ProblemDescriptor) {
            val file = descriptor.psiElement?.containingFile ?: return
            val document = PsiDocumentManager.getInstance(project).getDocument(file) ?: return
            val text = document.text
            val merged = DotEnvTemplates.merge(text, listOf(key))
            if (merged == text) return
            document.insertString(document.textLength, merged.substring(text.length))
            PsiDocumentManager.getInstance(project).commitDocument(document)
        }
    }
}
