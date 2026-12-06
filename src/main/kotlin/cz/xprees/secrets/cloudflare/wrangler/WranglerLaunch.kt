package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.execution.configurations.RunConfiguration
import com.intellij.execution.configurations.RunProfile
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.psi.PsiManager
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.run.DotenvTools
import cz.xprees.secrets.run.EnvFileReferences
import cz.xprees.secrets.run.EnvPatcher
import java.nio.file.Files
import java.nio.file.Path

/**
 * Secrets for `wrangler dev` and `vite` with the Cloudflare plugin, launched from a Node.js or npm run configuration, **without
 * writing them to disk** (see [WranglerLocalDev] for Wrangler's rules). EnvBridge resolves the configuration's references (and
 * those in the `.env` files Wrangler reads, [DotenvTools]) into process variables as for any launch; this makes sure Wrangler
 * passes them on to the Worker:
 *
 * - the Worker declares `secrets`: Wrangler takes its required names from the process environment already; nothing to do;
 * - otherwise `CLOUDFLARE_INCLUDE_PROCESS_ENV=true` is added to the launch's copy (never to the stored configuration), unless
 *   the configuration (or the IDE's environment) sets it itself; then the user's choice stands and `false` is warned about;
 * - a `.dev.vars` (or `.dev.vars.<env>`) file next to the Wrangler file makes Wrangler ignore the process environment, so the
 *   values can't reach the Worker: the launch goes on with a warning that names the file and the variables (no values).
 */
object WranglerLaunch {
    /** A launch that runs a Worker locally: its Wrangler file, Cloudflare environment and what decides how secrets get in. */
    class Target(
        val config: Path,
        val env: String?,
        val declaresSecrets: Boolean,
        /** The `.dev.vars` file Wrangler reads instead of the process environment, or null. */
        val devVars: Path?,
        val tool: DotenvTools.Tool,
    )

    /**
     * The local Worker [profile] starts (`wrangler dev`, `wrangler pages dev`, or Vite in a package that depends on the Cloudflare
     * plugin), or null when it starts none or no Wrangler file is found. Reads files and PSI: call off the EDT.
     */
    fun target(profile: RunProfile, configured: Map<String, String>): Target? {
        if (profile !is RunConfiguration) return null
        val detected = EnvFileReferences.dotenvTool(profile) ?: return null
        val directory = EnvFileReferences.dotenvDirectory(profile) ?: return null
        val stop = profile.project.basePath?.let { runCatching { Path.of(it) }.getOrNull() }
        val env: String?
        val config: Path?
        when (detected.tool) {
            DotenvTools.Tool.WRANGLER -> {
                env = detected.mode
                config = detected.config?.let { runCatching { directory.resolve(it).normalize() }.getOrNull() }?.takeIf { Files.isRegularFile(it) }
                    ?: WranglerLocalDev.findConfig(directory, stop)
            }
            DotenvTools.Tool.VITE -> {
                val packageJson = EnvPatcher.find(profile)?.first?.let { runCatching { it.dotenvCommand(profile) }.getOrNull() }?.packageJson ?: return null
                if (!DotenvTools.dependsOn(packageJson, WranglerLocalDev.VITE_PLUGIN)) return null
                env = WranglerLocalDev.safeEnv(configured[WranglerLocalDev.CLOUDFLARE_ENV] ?: System.getenv(WranglerLocalDev.CLOUDFLARE_ENV))
                config = WranglerLocalDev.findConfig(directory, stop)
            }
            else -> return null
        }
        if (config == null) return null
        val worker = modelOf(profile.project, config)?.worker(env)
        return Target(config, env, worker?.declaresSecrets == true, WranglerLocalDev.loadedDevVars(config.parent, env), detected.tool)
    }

    /** The model of the Wrangler file at [file], or null when it can't be read (no parser for its language). */
    fun modelOf(project: Project, file: Path): WranglerModel? {
        val fs = LocalFileSystem.getInstance()
        val virtualFile = fs.findFileByNioFile(file)
            ?: if (!ApplicationManager.getApplication().isReadAccessAllowed) fs.refreshAndFindFileByNioFile(file) else null
        virtualFile ?: return null
        return ReadAction.compute<WranglerModel?, RuntimeException> {
            if (project.isDisposed || !virtualFile.isValid) null else PsiManager.getInstance(project).findFile(virtualFile)?.let(WranglerModel::of)
        }
    }

    /** The launch's environment for Wrangler, and what to say about it (names only, never values). */
    class Adjusted(val environment: Map<String, String>, val warnings: List<String>, val note: String?) {
        override fun toString() = "Adjusted(keys=${environment.keys}, warnings=$warnings, note=$note)"
    }

    /**
     * Makes Wrangler pass the variables EnvBridge [injected] (names from secret managers) into the local Worker, see the class
     * comment. [parent] is the environment the process inherits (the IDE's).
     */
    fun adjust(target: Target?, environment: Map<String, String>, injected: Set<String>, parent: Map<String, String> = System.getenv()): Adjusted {
        if (target == null || injected.isEmpty()) return Adjusted(environment, emptyList(), null)
        val names = injected.sorted().joinToString(", ")
        val tool = target.tool.displayName
        target.devVars?.let { devVars ->
            return Adjusted(environment, listOf(SecretsBundle.message("wrangler.launch.devvars", devVars.fileName.toString(), tool, injected.size, names)), null)
        }
        fun value(key: String) = environment[key] ?: parent[key]
        if (value(WranglerLocalDev.LOAD_FROM_DOT_ENV).equals("false", ignoreCase = true)) {
            return Adjusted(environment, listOf(SecretsBundle.message("wrangler.launch.dotenv.off", WranglerLocalDev.LOAD_FROM_DOT_ENV, tool, injected.size, names)), null)
        }
        if (target.declaresSecrets) return Adjusted(environment, emptyList(), null)
        val include = value(WranglerLocalDev.INCLUDE_PROCESS_ENV)
        if (include != null) {
            val warnings = if (include.equals("true", ignoreCase = true)) emptyList()
            else listOf(SecretsBundle.message("wrangler.launch.include.off", WranglerLocalDev.INCLUDE_PROCESS_ENV, tool, injected.size, names))
            return Adjusted(environment, warnings, null)
        }
        return Adjusted(
            environment + (WranglerLocalDev.INCLUDE_PROCESS_ENV to "true"),
            emptyList(),
            SecretsBundle.message("wrangler.launch.include", WranglerLocalDev.INCLUDE_PROCESS_ENV, tool, injected.size),
        )
    }
}
