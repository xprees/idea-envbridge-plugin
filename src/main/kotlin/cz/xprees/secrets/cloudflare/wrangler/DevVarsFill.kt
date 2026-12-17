package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VfsUtil
import com.intellij.openapi.vfs.VfsUtilCore
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.cloudflare.ProviderSyncSource
import cz.xprees.secrets.core.io.SafeProjectFiles
import cz.xprees.secrets.core.io.UnsafeProjectFileException
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.EnvNames
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.ProjectTrust
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.editor.DotEnvTemplateFiles
import java.nio.file.Path

/**
 * The project's bound environment as the source of local values: only a provider that reads values ([ProviderSyncSource]).
 * [reference] writes the reference to one of its keys, explicit about the environment when [explicitEnvironment] (for a
 * `.env.<env>` file, whose bare references would read the environment its name stands for).
 */
class LocalDevSource(val source: ProviderSyncSource, val scope: SecretScope, private val scheme: String, private val defaults: SecretReference.Defaults) {
    val label: String get() = source.label

    fun reference(key: String, explicitEnvironment: Boolean): String {
        val defaults = if (explicitEnvironment) SecretReference.Defaults(defaults.projectId, "") else defaults
        return SecretReference.grammarFor(scheme).build(scheme, scope.copy(recursive = false), key, defaults).format()
    }

    companion object {
        /** The bound environment, or null when the project isn't bound to a provider that reads values. */
        fun bound(project: Project): LocalDevSource? {
            val bindings = SecretBindingService.getInstance(project)
            val provider = bindings.boundProvider()?.takeIf { it.readsValues } ?: return null
            val binding = bindings.bindingOrNull(provider) ?: return null
            val scope = binding.scope ?: return null
            return LocalDevSource(ProviderSyncSource(binding.connection, scope), scope, provider.referenceScheme, binding.defaults())
        }
    }
}

/**
 * *Fill .dev.vars from Secret Manager…*: writes the names a Wrangler environment lists in `secrets.required` (or keys picked from
 * the source) for `wrangler dev`, from the project's bound environment ([LocalDevSource]). Two ways, chosen in the dialog:
 *
 * - [Mode.REFERENCES] (preferred, and the default while no `.dev.vars` file is in the way): `NAME=<reference>` lines in `.env`
 *   / `.env.<env>`. No value touches the disk; EnvBridge resolves them when it launches `wrangler dev` ([WranglerLaunch]).
 * - [Mode.VALUES]: the values in plain text in `.dev.vars` / `.dev.vars.<env>`, for `wrangler dev` started outside the IDE. After
 *   a confirmation (and the prod guard's when the source is a production environment); the file is written owner-only
 *   ([WranglerLocalDev.writePrivate]) outside the editor's undo, and offered to `.gitignore`.
 *
 * Both compare by name only: names not in the file are added (ticked), names already there are overwritten only when ticked.
 * Values are read when the fill runs, used for this one write, and never logged, shown or put in a message.
 */
object DevVarsFill {
    enum class Mode { VALUES, REFERENCES }

    enum class Action { ADD, OVERWRITE }

    /** One name: [problem] says why it can't be written (never ticked then). */
    data class Row(val name: String, val action: Action, val selected: Boolean, val problem: String? = null) {
        val enabled: Boolean get() = problem == null
    }

    /** The file [mode] writes for Wrangler environment [env]. */
    fun targetName(mode: Mode, env: String?): String = if (mode == Mode.VALUES) WranglerLocalDev.devVarsName(env) else WranglerLocalDev.dotEnvName(env)

    /** The names in the dotenv file [file] (empty when it doesn't exist, or is a link or outside [project], see [SafeProjectFiles]). */
    fun existingNames(file: Path, project: Project? = null): Set<String> {
        val text = textOf(project, file) ?: return emptySet()
        return runCatching { DotEnv.parse(text).keys }.getOrDefault(emptySet())
    }

    /**
     * [file]'s text: its document when open (unsaved edits count), else the disk; null when it doesn't exist, or is a symbolic link
     * or outside the project (never read through, [SafeProjectFiles]).
     */
    private fun textOf(project: Project?, file: Path): String? {
        if (SafeProjectFiles.problem(project, file) != null) return null
        val virtualFile = LocalFileSystem.getInstance().findFileByNioFile(file)
        virtualFile?.let { FileDocumentManager.getInstance().getCachedDocument(it) }?.let { return it.text }
        return runCatching { SafeProjectFiles.readText(project, file) }.getOrNull()
    }

    /**
     * The rows for [names] (`secrets.required`; all of [source]'s keys when empty) against a file that has [existing]: *add* for a
     * name the file doesn't have (ticked), *overwrite* for one it has (unticked), a problem for a name the source doesn't have.
     */
    fun rows(names: List<String>, source: List<CloudflareSync.SourceKey>, existing: Set<String>): List<Row> {
        val keys = source.associateBy { it.key }
        return names.ifEmpty { source.map { it.key } }.distinct().map { name ->
            val key = keys[name]
            val action = if (name in existing) Action.OVERWRITE else Action.ADD
            val problem = when {
                // Names come from the Wrangler file or the secret manager: one that could add or change a line is never written
                !EnvNames.isDotEnvName(name) -> SecretsBundle.message("devvars.row.invalid.name")
                key == null -> SecretsBundle.message("devvars.row.not.in.source")
                else -> key.problem
            }
            Row(name, action, selected = problem == null && action == Action.ADD, problem = problem)
        }
    }

    /** What a fill did; [refused] when it wrote nothing. [failed]: name -> why (never a value). */
    data class Report(
        val file: String,
        val written: List<String> = emptyList(),
        val failed: Map<String, String> = emptyMap(),
        val refused: String? = null,
        val gitignore: Path? = null,
        /** A confirmation was declined. */
        val cancelled: Boolean = false,
    )

    /**
     * Writes the ticked [rows] into [directory]'s file for [mode] and [env]. Call on the EDT: [confirmPlaintext] and
     * [confirmProduction] ask there (values only), [readValues] reads the source (the dialog runs it under a progress).
     * [addToGitignore]: add `.dev.vars*` to `.gitignore` when the file isn't ignored yet (values only). Refuses, before asking or
     * reading anything, when the file (or that `.gitignore`) is a symbolic link or outside the project ([SafeProjectFiles]), and
     * refuses to read values for a project that isn't trusted ([ProjectTrust]).
     */
    fun run(
        project: Project,
        directory: Path,
        env: String?,
        mode: Mode,
        rows: List<Row>,
        source: LocalDevSource,
        addToGitignore: Boolean,
        confirmPlaintext: (Int, String) -> Boolean,
        confirmProduction: () -> Boolean,
        readValues: (Set<String>) -> Map<String, SecretValue> = { source.source.values(it) },
    ): Report {
        val name = targetName(mode, env)
        val file = directory.resolve(name)
        val chosen = rows.filter { it.selected && it.enabled }
        if (chosen.isEmpty()) return Report(name, refused = SecretsBundle.message("devvars.nothing.selected"))
        SafeProjectFiles.problem(project, file)?.let { return Report(name, refused = it) }
        if (mode == Mode.VALUES && addToGitignore) {
            val ignoreFile = GitIgnore.ignoreFileFor(file, project.basePath?.let { Path.of(it) })
            SafeProjectFiles.problem(project, ignoreFile)?.let { return Report(name, refused = it) }
        }
        if (mode == Mode.REFERENCES) {
            val lines = chosen.associate { row -> source.reference(row.name, env != null).let { row.name to (WranglerLocalDev.quote(it) ?: it) } }
            try {
                writeDocument(project, file, lines)
            } catch (e: UnsafeProjectFileException) {
                return Report(name, refused = e.message)
            }
            return Report(name, written = chosen.map { it.name })
        }
        // Values are read only for a trusted project (references above are just text)
        if (!ProjectTrust.isTrusted(project)) return Report(name, refused = ProjectTrust.message())
        if (!confirmPlaintext(chosen.size, name)) return Report(name, refused = SecretsBundle.message("devvars.cancelled"), cancelled = true)
        if (ProdGuard.needsConfirmation(project, source.scope.environment) && !confirmProduction()) {
            return Report(name, refused = SecretsBundle.message("devvars.cancelled"), cancelled = true)
        }
        val values = try {
            readValues(chosen.map { it.name }.toSet())
        } catch (e: SecretProviderException) {
            return Report(name, refused = SecretsBundle.message("devvars.read.failed", source.label, e.message.orEmpty()))
        }
        val failed = LinkedHashMap<String, String>()
        val lines = LinkedHashMap<String, String>()
        for (row in chosen) {
            val value = values[row.name]
            when {
                value == null -> failed[row.name] = SecretsBundle.message("devvars.row.gone", source.label)
                else -> WranglerLocalDev.quote(value.reveal())?.let { lines[row.name] = it } ?: run { failed[row.name] = SecretsBundle.message("devvars.row.unwritable") }
            }
        }
        if (lines.isNotEmpty()) {
            try {
                writeValues(project, file, lines)
            } catch (e: UnsafeProjectFileException) {
                return Report(name, failed = failed, refused = e.message)
            } catch (e: java.io.IOException) {
                return Report(name, failed = failed, refused = SecretsBundle.message("devvars.write.failed", name, e.javaClass.simpleName))
            }
        }
        val gitignore = if (addToGitignore && lines.isNotEmpty()) {
            try {
                addIgnorePattern(project, file, WranglerLocalDev.DEV_VARS_PATTERN)
            } catch (e: UnsafeProjectFileException) {
                failed[GitIgnore.ignoreFileFor(file, project.basePath?.let { Path.of(it) }).fileName.toString()] = e.message.orEmpty()
                null
            }
        } else {
            null
        }
        return Report(name, written = lines.keys.toList(), failed = failed, gitignore = gitignore)
    }

    /**
     * Writes values into [file] owner-only, past the editor: an open document is saved first and reloaded from the disk after.
     * The merge reads [file] without following a link ([SafeProjectFiles.readText]), so a linked file is never copied in.
     */
    private fun writeValues(project: Project, file: Path, lines: Map<String, String>) {
        SafeProjectFiles.check(project, file)
        val fdm = FileDocumentManager.getInstance()
        LocalFileSystem.getInstance().findFileByNioFile(file)?.let { fdm.getCachedDocument(it) }?.let { document ->
            if (fdm.isDocumentUnsaved(document)) fdm.saveDocument(document)
        }
        val before = SafeProjectFiles.readText(project, file).orEmpty()
        WranglerLocalDev.writePrivate(file, WranglerLocalDev.merge(before, lines))
        VfsUtil.markDirtyAndRefresh(false, false, false, file.toFile())
    }

    /** Writes text without values (references, `.gitignore` lines) through the document, like the other `.env` writes. */
    private fun writeDocument(project: Project, file: Path, lines: Map<String, String>) {
        SafeProjectFiles.check(project, file)
        val directory = VfsUtil.createDirectories(file.parent.toString())
        val existing = directory.findChild(file.fileName.toString())
        val before = existing?.let { DotEnvTemplateFiles.text(it) }.orEmpty()
        val merged = WranglerLocalDev.merge(before, lines)
        WriteCommandAction.runWriteCommandAction(project, SecretsBundle.message("devvars.command", file.fileName.toString()), null, {
            val target = existing ?: directory.createChildData(this, file.fileName.toString())
            DotEnvTemplateFiles.write(project, target, before, merged)
        })
    }

    /** Whether [file] (written or to be written) isn't covered by a `.gitignore` of its repository. */
    fun needsGitignore(project: Project, file: Path): Boolean = !GitIgnore.isIgnored(file, project.basePath?.let { Path.of(it) })

    /**
     * Adds [pattern] to the `.gitignore` of [file]'s repository (created when missing), unless [file] is ignored already.
     * Returns the `.gitignore` written, or null. Call on the EDT.
     *
     * @throws UnsafeProjectFileException when that `.gitignore` is a symbolic link or outside the project ([SafeProjectFiles]);
     *   nothing is read or written then
     */
    fun addIgnorePattern(project: Project, file: Path, pattern: String): Path? {
        ApplicationManager.getApplication().assertIsDispatchThread()
        val stop = project.basePath?.let { Path.of(it) }
        if (GitIgnore.isIgnored(file, stop)) return null
        val ignoreFile = GitIgnore.ignoreFileFor(file, stop)
        SafeProjectFiles.check(project, ignoreFile)
        val directory = VfsUtil.createDirectories(ignoreFile.parent.toString())
        val existing = directory.findChild(".gitignore")
        val before = existing?.let { runCatching { VfsUtilCore.loadText(it) }.getOrNull() ?: DotEnvTemplateFiles.text(it) }.orEmpty()
        val content = buildString {
            append(before)
            if (before.isNotEmpty() && !before.endsWith("\n")) append('\n')
            append(SecretsBundle.message("devvars.gitignore.comment")).append('\n').append(pattern).append('\n')
        }
        WriteCommandAction.runWriteCommandAction(project, SecretsBundle.message("devvars.gitignore.command"), null, {
            val target = existing ?: directory.createChildData(this, ".gitignore")
            DotEnvTemplateFiles.write(project, target, before, content)
        })
        return ignoreFile
    }
}
