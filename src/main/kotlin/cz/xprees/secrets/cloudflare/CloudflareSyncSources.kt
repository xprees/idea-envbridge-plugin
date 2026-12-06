package cz.xprees.secrets.cloudflare

import com.intellij.openapi.project.Project
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.run.EnvFileReferences

/**
 * The secrets of one folder of an environment of a value-reading provider ([only]: just these keys, a selection in the tool
 * window). Keys come from the listing (cached is fine: only names are used); values are read fresh when the sync runs.
 */
class ProviderSyncSource(
    private val connection: SecretConnection,
    private val scope: SecretScope,
    private val only: Set<String>? = null,
) : CloudflareSync.SyncSource {
    init {
        require(SecretProvider.byId(connection.providerId)?.readsValues != false) { "${connection.name} can't read values" }
    }

    override val label: String = buildString {
        append(connection.name).append(' ').append(scope.environment)
        if (SecretScope.normalizePath(scope.path) != "/") append(':').append(SecretScope.normalizePath(scope.path))
    }

    override val complete: Boolean get() = only == null

    private fun entries(fresh: Boolean): List<SecretEntry> =
        SecretsService.getInstance().secrets(connection, scope.copy(recursive = false), fresh = fresh)
            .filter { only == null || it.key in only }
            // The last of a key wins, as a launch reads it
            .associateBy { it.key }.values.toList()

    override fun keys(): List<CloudflareSync.SourceKey> = entries(fresh = false).map {
        CloudflareSync.SourceKey(it.key, if (it.valueHidden) "its value can't be read in ${connection.name}" else null)
    }

    override fun values(keys: Set<String>): Map<String, SecretValue> =
        entries(fresh = true).filter { it.key in keys && !it.valueHidden }.associate { it.key to it.value }
}

/**
 * A `.env` file ([text] gives its current content): plain values as they are, references (and binding comments) resolved as a
 * launch resolves them, with the environment the file's name stands for (`.env.production` → `prod`). A whole-scope import, a
 * reference that can't be parsed or one into a write-only provider can't be synced and says so. Values are read only when
 * the sync runs.
 */
class DotEnvSyncSource(private val project: Project, private val fileName: String, private val text: () -> String) : CloudflareSync.SyncSource {
    override val label: String get() = fileName

    override val complete: Boolean get() = true

    private val resolver get() = LaunchSecretResolver.getInstance(project)

    private fun plan(): Pair<Map<String, String>, EnvResolution.Plan> {
        val envs = DotEnv.parse(text(), resolver.schemes())
        return envs to resolver.plan(envs)
    }

    override fun keys(): List<CloudflareSync.SourceKey> {
        val (envs, plan) = plan()
        val imports = plan.scopes.map { it.variable }.toSet()
        return envs.keys.map { key ->
            val problem = when {
                key in plan.errors -> "its reference can't be read: ${plan.errors[key]}"
                key in plan.skipped -> "it refers to a write-only provider (no value to read)"
                key in imports -> "it imports a whole scope; sync that place from the Secrets tool window"
                key in plan.explicit && plan.explicit[key].isNullOrEmpty() -> "the value is empty"
                else -> null
            }
            CloudflareSync.SourceKey(key, problem)
        }
    }

    override fun values(keys: Set<String>): Map<String, SecretValue> {
        val envs = DotEnv.parse(text(), resolver.schemes()).filterKeys { it in keys }
        val plan = resolver.plan(envs)
        if (plan.references.isEmpty()) return plan.explicit.mapValues { SecretValue(it.value) }
        // References of `.env.production` read the environment its name stands for, as launches do
        val fileEnvironment = ProjectSecretsSettings.getInstance(project).envFileNames().environmentFor(fileName, EnvFileReferences.knownEnvironments(project))
        val variableEnvironments = fileEnvironment?.let { environment -> plan.references.keys.associateWith { environment } }.orEmpty()
        val resolved = resolver.resolve(plan.copy(scopes = emptyList(), skipped = emptyMap(), errors = emptyMap()), fresh = true, variableEnvironments = variableEnvironments)
        return resolved.environment.filterKeys { it in keys }.mapValues { SecretValue(it.value) }
    }
}
