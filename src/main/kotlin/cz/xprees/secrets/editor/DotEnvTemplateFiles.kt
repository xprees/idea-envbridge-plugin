package cz.xprees.secrets.editor

import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.io.SafeProjectFiles
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.DotEnvTemplates
import cz.xprees.secrets.core.resolve.KeysIndex

/**
 * `.env` templates in the IDE (see [DotEnvTemplates] for names and rules): the `.env` files next to a template, keeping a template
 * up to date with them ([updateTemplate]) and making a `.env` file from one ([createFromTemplate]). Nothing here ever writes a
 * value of a secret: templates get `KEY=` lines, new `.env` files get binding comments (`KEY= # infisical://KEY`).
 */
object DotEnvTemplateFiles {
    private const val MAX_BYTES = 256 * 1024L

    /** The text of [file] (its document when open, so unsaved edits count), or null when it is too large or can't be read. */
    fun text(file: VirtualFile): String? {
        if (!file.isValid || file.isDirectory || file.length > MAX_BYTES) return null
        FileDocumentManager.getInstance().getCachedDocument(file)?.let { return it.text }
        return runCatching { VfsUtilCore.loadText(file) }.getOrNull()
    }

    /** The `.env` files of [directory] that may hold values (no templates): `.env`, `.env.local`, then the others by name. */
    fun dotenvFiles(directory: VirtualFile): List<VirtualFile> =
        directory.children.orEmpty()
            .filter { !it.isDirectory && DotEnvLines.isSecretsFile(it.name) }
            .sortedWith(compareBy<VirtualFile> { listOf(".env", ".env.local").indexOf(it.name).let { i -> if (i < 0) 2 else i } }.thenBy { it.name })

    /** The variables of the `.env` files of [directory], in order (later files win; binding comments read as their reference). */
    fun dotenvVariables(directory: VirtualFile): LinkedHashMap<String, String> {
        val schemes = SecretProvider.all().map { it.referenceScheme }
        val result = LinkedHashMap<String, String>()
        for (file in dotenvFiles(directory)) {
            val text = text(file) ?: continue
            runCatching { DotEnv.parse(text, schemes) }.getOrNull()?.forEach { (key, value) -> if (key !in result || value.isNotEmpty()) result[key] = value }
        }
        return result
    }

    /** The template of [directory]: the first of [DotEnvTemplates.NAMES] that exists there. */
    fun template(directory: VirtualFile): VirtualFile? = DotEnvTemplates.NAMES.firstNotNullOfOrNull { directory.findChild(it)?.takeIf { f -> !f.isDirectory } }

    /** What [updateTemplate] did. */
    data class Update(
        val template: VirtualFile,
        val added: List<String>,
        val created: Boolean,
        /** Keys left out because they aren't dotenv names ([DotEnvTemplates.invalidKeys]). */
        val skipped: List<String> = emptyList(),
    )

    /**
     * Writes the template of [directory] (creates [DotEnvTemplates.DEFAULT_NAME] when there is none): appends a `KEY=` line for
     * each key of the directory's `.env` files and of [secretKeys] (the bound environment's secrets) it doesn't mention yet.
     * Existing lines, comments, placeholder values and keys stay. Never writes a value. Call on the EDT.
     *
     * @throws cz.xprees.secrets.core.io.UnsafeProjectFileException when the template is a symbolic link or outside the project
     *   ([SafeProjectFiles]); nothing is read or written then
     */
    fun updateTemplate(project: Project, directory: VirtualFile, secretKeys: Collection<String>): Update {
        val existing = template(directory)
        SafeProjectFiles.check(project, directory, existing?.name ?: DotEnvTemplates.DEFAULT_NAME)
        val before = existing?.let(::text).orEmpty()
        val keys = dotenvVariables(directory).keys + secretKeys
        val added = DotEnvTemplates.missing(before, keys)
        val skipped = DotEnvTemplates.invalidKeys(keys)
        if (existing != null && added.isEmpty()) return Update(existing, emptyList(), created = false, skipped = skipped)
        val merged = DotEnvTemplates.merge(before, keys)
        var file: VirtualFile? = existing
        WriteCommandAction.runWriteCommandAction(project, SecretsBundle.message("template.update.command"), null, {
            val target = file ?: directory.createChildData(this, DotEnvTemplates.DEFAULT_NAME).also { file = it }
            write(project, target, before, merged)
        })
        return Update(file!!, added, created = existing == null, skipped = skipped)
    }

    /**
     * Creates (or replaces) the file [targetName] next to [template] from it: every key that is a secret of the bound environment
     * is bound to it with a comment (`KEY= # infisical://KEY`, the form of *Bind to Secret*), the other lines are copied as they are
     * (placeholder or empty). Never writes a secret's value. The caller asks before replacing a file. Call on the EDT.
     *
     * @return the file and the keys bound to secrets
     * @throws cz.xprees.secrets.core.io.UnsafeProjectFileException when the template or [targetName] is a symbolic link or
     *   outside the project ([SafeProjectFiles]); nothing is read or written then
     */
    fun createFromTemplate(project: Project, template: VirtualFile, targetName: String): Pair<VirtualFile, List<String>> {
        unsafe(project, template, targetName)?.let { throw cz.xprees.secrets.core.io.UnsafeProjectFileException(it) }
        val text = text(template).orEmpty()
        val snapshot = KeysIndex.getInstance(project).current()
        val bound = snapshot?.boundKeys.orEmpty()
        val references = DotEnvTemplates.keys(text).filter { it.name in bound }.associate { it.name to snapshot!!.reference(it.name) }
        val content = DotEnvTemplates.instantiate(text, references, SecretProvider.all().map { it.referenceScheme })
        val directory = template.parent
        var file: VirtualFile? = null
        WriteCommandAction.runWriteCommandAction(project, SecretsBundle.message("template.create.command", targetName), null, {
            val target = directory.findChild(targetName) ?: directory.createChildData(this, targetName)
            file = target
            write(project, target, null, content)
        })
        return file!! to references.keys.toList()
    }

    /**
     * Why [createFromTemplate] would refuse: the template (read and copied) or the file [targetName] next to it (written) is a
     * symbolic link or outside the project. Null when both are fine.
     */
    fun unsafe(project: Project, template: VirtualFile, targetName: String): String? =
        SafeProjectFiles.problem(project, template) ?: SafeProjectFiles.problem(project, template.parent, targetName)

    /**
     * Writes [content] to [file]; when only appending to [before], inserts the new end so the rest of the document is untouched.
     * Goes through the document (undo, local history): only for text without secret values. Call in a write command. Refuses a
     * symbolic link or a file outside the project ([SafeProjectFiles]): the VFS would write through it.
     */
    internal fun write(project: Project, file: VirtualFile, before: String?, content: String) {
        SafeProjectFiles.check(project, file)
        val document = FileDocumentManager.getInstance().getDocument(file)
        if (document == null) {
            // No document (too large, or not a text file type): write the bytes
            file.setBinaryContent(content.toByteArray(file.charset))
            return
        }
        if (before != null && document.text == before && content.startsWith(before)) {
            document.insertString(document.textLength, content.substring(before.length))
        } else {
            document.setText(content)
        }
        FileDocumentManager.getInstance().saveDocument(document)
    }
}
