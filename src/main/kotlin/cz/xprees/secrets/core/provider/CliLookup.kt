package cz.xprees.secrets.core.provider

import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/**
 * How EnvBridge finds and starts the command-line tools it signs in with (`bw`, `op`, `aws`; Wrangler has its own copy of
 * the same rules in `WranglerLogin`). These tools get master passwords, session and service account tokens, so the binary
 * must not come from the project:
 * - only absolute PATH entries are searched: a relative one (`.`, `bin`, empty) would resolve against the IDE's working
 *   directory, which is the project folder when the IDE was started with `idea .`;
 * - a `node_modules/.bin` entry belongs to a project, so it is skipped too;
 * - the tool runs in [workingDirectory], a directory EnvBridge chooses, never the IDE's (possibly project) directory.
 */
object CliLookup {
    /** The absolute directories of [path] (by default the IDE's PATH), without relative entries and `node_modules/.bin`. */
    fun pathDirectories(path: String? = System.getenv("PATH")): List<Path> =
        path.orEmpty().split(File.pathSeparatorChar).filter { it.isNotBlank() }
            .mapNotNull { runCatching { Path.of(it.trim()) }.getOrNull() }
            .filter { it.isAbsolute && !it.normalize().toString().replace('\\', '/').contains("node_modules/.bin") }

    /** Every file named one of [names] in the [pathDirectories] of [path], in PATH order. */
    fun onPath(names: List<String>, path: String? = System.getenv("PATH")): List<Path> =
        pathDirectories(path).flatMap { dir -> names.mapNotNull { runCatching { dir.resolve(it) }.getOrNull() } }

    /** A configured binary: only an absolute path is accepted (a relative one would resolve against the IDE's directory). */
    fun configured(raw: String): Path? = runCatching { Path.of(raw.trim()) }.getOrNull()?.takeIf { it.isAbsolute && Files.isRegularFile(it) }

    /** The directory the tools run in: the user's home (never the IDE's working directory, which may be the project). */
    fun workingDirectory(): File {
        val home = System.getProperty("user.home")?.takeIf { it.isNotBlank() }?.let(::File)
        return home?.takeIf { it.isAbsolute && it.isDirectory } ?: File(System.getProperty("java.io.tmpdir")).absoluteFile
    }
}
