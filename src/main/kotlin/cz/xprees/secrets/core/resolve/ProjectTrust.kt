package cz.xprees.secrets.core.resolve

import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.project.Project
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.provider.SecretProviderException

/**
 * The Trusted Projects gate: secret values are resolved for a project (into a process, a terminal, a file or a database
 * connection, or listed in the background for the editor) only once the user trusts it. An untrusted project's files —
 * `.idea/workspace.xml`, run configurations, `.env` files, provider project files — are attacker-controlled, and the IDE itself
 * refuses to run their code (build scripts, the terminal's project environment) until the project is trusted.
 *
 * User-initiated paths tell the user ([message]); background paths stay quiet ([allowsBackground]). The resolver checks again
 * ([check]), so a path that forgets the early check still fails closed.
 */
object ProjectTrust {
    private val LOG = logger<ProjectTrust>()

    /** Whether [project] is trusted (Trusted Projects). A disposed project is not. */
    fun isTrusted(project: Project): Boolean = !project.isDisposed && TrustedProjects.isProjectTrusted(project)

    /** What an untrusted project's user-initiated action says: trust the project first. */
    fun message(): String = SecretsBundle.message("trust.required")

    /** Throws [UntrustedProjectException] unless [project] is trusted. */
    fun check(project: Project) {
        if (!isTrusted(project)) throw UntrustedProjectException()
    }

    /**
     * For background and automatic paths: whether [what] may run for [project]. When not, logs a debug line (no secret, no
     * reference) and the caller does nothing.
     */
    fun allowsBackground(project: Project, what: String): Boolean {
        if (isTrusted(project)) return true
        if (LOG.isDebugEnabled) LOG.debug("EnvBridge: $what skipped, the project isn't trusted")
        return false
    }
}

/** Secrets were asked for in a project that isn't trusted; nothing was fetched. */
class UntrustedProjectException : SecretProviderException(Kind.CONFIGURATION, ProjectTrust.message())
