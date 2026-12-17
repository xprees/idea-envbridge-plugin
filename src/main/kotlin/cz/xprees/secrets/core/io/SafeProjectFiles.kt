package cz.xprees.secrets.core.io

import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.roots.ProjectRootManager
import com.intellij.openapi.vfs.VFileProperty
import com.intellij.openapi.vfs.VirtualFile
import cz.xprees.secrets.SecretsBundle
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.Path

/** A project file EnvBridge refused to read or write ([SafeProjectFiles]); the message is for the user and names the file. */
class UnsafeProjectFileException(message: String) : IOException(message)

/**
 * The check before EnvBridge reads or writes a project file whose name comes from the project (`.env`, `.env.example`,
 * `.dev.vars`, `.gitignore`, …). A repository can commit symbolic links, and both the IDE's VFS (it truncates the file in place)
 * and plain NIO follow them, so a committed `.env -> .git/config` or `.dev.vars -> ~/.aws/credentials` would make an ordinary
 * action change or copy a file elsewhere. A file is refused when:
 *
 * - it is a symbolic link itself (dangling ones included), wherever it points;
 * - it lies under the project's base path or one of its content roots, but its real location (the parent's real path plus its
 *   name) doesn't: a folder on the way is a link pointing out of the project. Links that stay inside are fine.
 *
 * A file outside every project root (a parent repository's `.gitignore`, a folder the user picked) only gets the first check: the
 * location was the user's choice, not the repository's. The link is never followed, replaced or deleted; the user is told.
 */
object SafeProjectFiles {
    /** Why [file] can't be read or written, for the user; null when it can. */
    fun problem(project: Project?, file: Path): String? {
        val target = try {
            file.toAbsolutePath().normalize()
        } catch (_: InvalidPathException) {
            return SecretsBundle.message("safe.files.outside", file.toString(), file.toString())
        }
        val shown = display(project, target)
        if (Files.isSymbolicLink(target)) return SecretsBundle.message("safe.files.symlink", shown)
        val parent = target.parent ?: return null
        val name = target.fileName?.toString() ?: return null
        val real = realPath(parent)?.resolve(name) ?: return SecretsBundle.message("safe.files.outside", shown, parent.toString())
        val containing = roots(project).filter { target.startsWith(it) }
        if (containing.isEmpty()) return null
        if (containing.none { root -> realPath(root)?.let { real.startsWith(it) } == true }) {
            return SecretsBundle.message("safe.files.outside", shown, real.toString())
        }
        return null
    }

    /** [problem] for an existing file of the VFS (a non-local one, such as the tests' in-memory file system, only has the link check). */
    fun problem(project: Project?, file: VirtualFile): String? {
        if (file.`is`(VFileProperty.SYMLINK)) return SecretsBundle.message("safe.files.symlink", display(project, file))
        val path = nioPath(file) ?: return null
        return problem(project, path)
    }

    /** [problem] for the file [name] in [directory], which may not exist yet. */
    fun problem(project: Project?, directory: VirtualFile, name: String): String? {
        directory.findChild(name)?.let { child -> if (child.`is`(VFileProperty.SYMLINK)) return problem(project, child) }
        val path = nioPath(directory) ?: return null
        return problem(project, path.resolve(name))
    }

    /** Throws [UnsafeProjectFileException] when [problem] finds one. */
    fun check(project: Project?, file: Path) {
        problem(project, file)?.let { throw UnsafeProjectFileException(it) }
    }

    fun check(project: Project?, file: VirtualFile) {
        problem(project, file)?.let { throw UnsafeProjectFileException(it) }
    }

    fun check(project: Project?, directory: VirtualFile, name: String) {
        problem(project, directory, name)?.let { throw UnsafeProjectFileException(it) }
    }

    /**
     * The UTF-8 text of [file] after [check], or null when it doesn't exist. Opened without following a link, so one put there
     * after the check isn't read through either.
     */
    fun readText(project: Project?, file: Path): String? {
        check(project, file)
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return null
        return Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS).use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
    }

    private fun nioPath(file: VirtualFile): Path? = if (file.isInLocalFileSystem) runCatching { file.fileSystem.getNioPath(file) }.getOrNull() else null

    /** The project's base path and local content roots, absolute and normalized (not resolved). */
    private fun roots(project: Project?): List<Path> {
        if (project == null || project.isDisposed || project.isDefault) return emptyList()
        val result = mutableListOf<Path>()
        project.basePath?.let { runCatching { Path.of(it) }.getOrNull() }?.let(result::add)
        val contentRoots = ReadAction.compute<Array<VirtualFile>, RuntimeException> { ProjectRootManager.getInstance(project).contentRoots }
        contentRoots.mapNotNullTo(result) { nioPath(it) }
        return result.map { it.toAbsolutePath().normalize() }.distinct()
    }

    /**
     * The real path of [path]: its deepest existing ancestor resolved (links followed), plus the rest of the names as they are.
     * Null when that ancestor can't be resolved (a dangling link).
     */
    private fun realPath(path: Path): Path? {
        var existing: Path? = path
        val rest = ArrayDeque<String>()
        while (existing != null && !Files.exists(existing, LinkOption.NOFOLLOW_LINKS)) {
            existing.fileName?.let { rest.addFirst(it.toString()) }
            existing = existing.parent
        }
        if (existing == null) return null
        var real = try {
            existing.toRealPath()
        } catch (_: IOException) {
            return null
        }
        rest.forEach { real = real.resolve(it) }
        return real
    }

    /** [file] relative to the project root that holds it, else its full path. */
    private fun display(project: Project?, file: Path): String =
        roots(project).filter { file.startsWith(it) && file != it }.maxByOrNull { it.nameCount }?.relativize(file)?.toString() ?: file.toString()

    private fun display(project: Project?, file: VirtualFile): String = nioPath(file)?.let { display(project, it.toAbsolutePath().normalize()) } ?: file.path
}
