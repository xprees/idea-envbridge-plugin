package cz.xprees.secrets.core.resolve

import cz.xprees.secrets.core.provider.CopyResult
import cz.xprees.secrets.core.provider.MoveResult

import cz.xprees.secrets.core.model.ProviderEnvironment

import cz.xprees.secrets.core.model.SecretValue

import cz.xprees.secrets.core.provider.WriteOutcome

import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretFolder
import cz.xprees.secrets.core.model.SecretMetadata
import cz.xprees.secrets.core.provider.MetadataEditor
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretsClient
import cz.xprees.secrets.core.settings.SecretsAppSettings
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Entry point for reading secrets, with the memory-only cache used by browsing and editor features. Launches pass
 * `fresh = true` and always get current values. Nothing is ever written to disk. All calls block: use them off the EDT.
 */
@Service(Service.Level.APP)
class SecretsService {
    private class Cached<T>(val value: T, val at: Long)

    private val secretCache = ConcurrentHashMap<Pair<String, SecretScope>, Cached<List<SecretEntry>>>()
    private val projectCache = ConcurrentHashMap<String, Cached<List<ProviderProject>>>()

    /**
     * Bumped by [invalidate] (per connection, or all at once): a read that started before an invalidation (a Sign Out) must
     * not put what it fetched back into the cache afterwards.
     */
    private val generations = ConcurrentHashMap<String, AtomicLong>()
    private val allGeneration = AtomicLong()

    private fun generation(connectionId: String): Pair<Long, Long> =
        allGeneration.get() to generations.computeIfAbsent(connectionId) { AtomicLong() }.get()

    /**
     * Caches [value] under [key] unless [connectionId] was invalidated since [generation] was taken. Checked again after the
     * write, so an invalidation racing with it removes the entry rather than leaving it behind.
     */
    private fun <K : Any, V : Any> cacheIfCurrent(cache: ConcurrentHashMap<K, V>, key: K, value: V, connectionId: String, generation: Pair<Long, Long>) {
        if (generation(connectionId) != generation) return
        cache[key] = value
        if (generation(connectionId) != generation) cache.remove(key, value)
    }

    fun provider(connection: SecretConnection): SecretProvider = SecretProvider.byId(connection.providerId)
        ?: throw SecretProviderException(SecretProviderException.Kind.CONFIGURATION, "Unknown provider '${connection.providerId}'")

    fun client(connection: SecretConnection): SecretsClient = provider(connection).createClient(connection)

    /**
     * Secrets of [scope]: cached ones if younger than the cache TTL (or than [maxAgeMs] when given, as the keys index asks),
     * else read now and cached. [fresh] always reads (launches).
     */
    fun secrets(connection: SecretConnection, scope: SecretScope, fresh: Boolean = false, maxAgeMs: Long? = null): List<SecretEntry> {
        val key = connection.id to scope
        if (!fresh) secretCache[key]?.takeIf { isFresh(it.at, maxAgeMs) }?.let { return it.value }
        val generation = generation(connection.id)
        return client(connection).listSecrets(scope, fresh).also { cacheIfCurrent(secretCache, key, Cached(it, now()), connection.id, generation) }
    }

    /**
     * Tells [connection]'s provider that [scopes] are about to be read (see [SecretsClient.prefetch]); scopes the cache already
     * has are left out unless [fresh]. Never fails. Off the EDT.
     */
    fun prefetch(connection: SecretConnection, scopes: Collection<SecretScope>, fresh: Boolean) {
        val needed = scopes.distinct().filter { fresh || secretCache[connection.id to it]?.takeIf { c -> isFresh(c.at, null) } == null }
        if (needed.size < 2) return
        runCatching { client(connection).prefetch(needed) }
    }

    /** The connection's projects, cached like [secrets]. */
    fun projects(connection: SecretConnection, fresh: Boolean = false, maxAgeMs: Long? = null): List<ProviderProject> {
        if (!fresh) projectCache[connection.id]?.takeIf { isFresh(it.at, maxAgeMs) }?.let { return it.value }
        val generation = generation(connection.id)
        return client(connection).listProjects().also { cacheIfCurrent(projectCache, connection.id, Cached(it, now()), connection.id, generation) }
    }

    fun folders(connection: SecretConnection, scope: SecretScope): List<SecretFolder> = client(connection).listFolders(scope)

    /** Every folder of an environment, root first, walking [maxDepth] levels down (at most [maxCount]). Off the EDT. */
    fun allFolders(connection: SecretConnection, projectId: String, environment: String, maxDepth: Int = 4, maxCount: Int = 200): List<String> {
        val found = mutableListOf("/")
        var level = listOf("/")
        repeat(maxDepth) {
            if (level.isEmpty() || found.size >= maxCount) return@repeat
            level = level.flatMap { parent -> folders(connection, SecretScope(projectId, environment, parent)).map { it.path } }
            found += level
        }
        return found.distinct().take(maxCount)
    }

    /** Creates a secret (see [SecretsClient.createSecret]) and forgets the connection's cached values so it shows up. Off the EDT. */
    fun createSecret(
        connection: SecretConnection,
        scope: SecretScope,
        key: String,
        value: SecretValue,
        comment: String = "",
        metadata: SecretMetadata? = null,
    ): WriteOutcome {
        checkWritesAllowed(connection, scope)
        // Forgotten even after a failure: a write can be half done (the value saved, a note not)
        try {
            val client = client(connection)
            return if (metadata == null) client.createSecret(scope, key, value, comment) else client.createSecret(scope, key, value, comment, metadata)
        } finally {
            invalidate(connection.id)
        }
    }

    /**
     * Changes a secret (see [SecretsClient.updateSecret]), renaming it to [newKey] when given, and forgets the connection's
     * cached values. Off the EDT.
     */
    fun updateSecret(connection: SecretConnection, scope: SecretScope, key: String, value: SecretValue, comment: String? = null, newKey: String? = null): WriteOutcome {
        checkWritesAllowed(connection, scope)
        try {
            return client(connection).updateSecret(scope, key, value, comment, newKey)
        } finally {
            invalidate(connection.id)
        }
    }

    /** Moves secrets between folders or environments (see [SecretsClient.moveSecrets]); forgets cached values. Off the EDT. */
    fun moveSecrets(connection: SecretConnection, source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope, overwrite: Boolean): MoveResult {
        checkWritesAllowed(connection, source, destination)
        try {
            return client(connection).moveSecrets(source, secrets, destination, overwrite)
        } finally {
            invalidate(connection.id)
        }
    }

    /** Copies secrets to another folder or environment (see [SecretsClient.copySecrets]); forgets cached values. Off the EDT. */
    fun copySecrets(connection: SecretConnection, source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope): CopyResult {
        checkWritesAllowed(connection, source, destination)
        try {
            return client(connection).copySecrets(source, secrets, destination)
        } finally {
            invalidate(connection.id)
        }
    }

    /**
     * Deletes secrets of one folder, one by one; returns what happened to each (an exception's message for those that
     * failed). Forgets cached values. Off the EDT.
     */
    fun deleteSecrets(connection: SecretConnection, scope: SecretScope, keys: List<String>): Map<String, Result<WriteOutcome>> {
        checkWritesAllowed(connection, scope)
        val client = client(connection)
        try {
            return keys.associateWith { key -> runCatching { client.deleteSecret(scope, key) } }
        } finally {
            invalidate(connection.id)
        }
    }

    /**
     * Runs a provider-specific write ([block] gets [connection]'s client) after the same checks as every other write (*Read-only*,
     * a provider that can't write, a pinned version), and forgets the connection's cached values afterwards (also after a
     * failure: a batch can be half done). For writes the generic methods can't express, such as *Sync to Cloudflare…*. Off the EDT.
     */
    fun <T> write(connection: SecretConnection, scope: SecretScope, block: (SecretsClient) -> T): T {
        checkWritesAllowed(connection, scope)
        try {
            return block(client(connection))
        } finally {
            invalidate(connection.id)
        }
    }

    /** Whether writing to secret managers is allowed (not turned off with *Read-only* in the settings). */
    val writesAllowed: Boolean get() = !SecretsAppSettings.getInstance().state.readOnly

    /** [writesAllowed], and [connection]'s provider can write (null: any connection). */
    fun writesAllowed(connection: SecretConnection?): Boolean =
        writesAllowed && (connection == null || SecretProvider.byId(connection.providerId)?.supportsWrites != false)

    /** Whether the provider with [providerId] can write and *Read-only* is off. */
    fun writesAllowed(providerId: String): Boolean = writesAllowed && SecretProvider.byId(providerId)?.supportsWrites != false

    /**
     * Every write passes here, so *Read-only* holds whatever UI asked for it. A scope pinned to a version ([SecretScope.version],
     * from a reference such as `aws-sm://…?versionStage=AWSPREVIOUS`) is never written: writes go to the current version.
     */
    private fun checkWritesAllowed(connection: SecretConnection, vararg scopes: SecretScope) {
        scopes.firstOrNull { it.version != null }?.let {
            throw SecretProviderException(
                SecretProviderException.Kind.CONFIGURATION,
                "${it.environment} is pinned to a version (${it.version}): EnvBridge only reads pinned versions and writes the current one",
            )
        }
        if (!writesAllowed) {
            throw SecretProviderException(
                SecretProviderException.Kind.CONFIGURATION,
                "Read-only is on (Settings › Tools › EnvBridge): this IDE doesn't create, change, move or delete secrets and environments",
            )
        }
        val provider = SecretProvider.byId(connection.providerId)
        if (provider?.supportsWrites == false) {
            throw SecretProviderException(
                SecretProviderException.Kind.CONFIGURATION,
                "${provider.displayName} connections are read-only in this version of EnvBridge",
            )
        }
    }

    /**
     * Starts the rotation of the secret behind [scope], or of the rotation managing its secret [key] when given (see
     * [SecretsClient.rotateSecret]); forgets cached values. Off the EDT.
     */
    fun rotateSecret(connection: SecretConnection, scope: SecretScope, key: String? = null) {
        checkWritesAllowed(connection, scope)
        try {
            if (key == null) client(connection).rotateSecret(scope) else client(connection).rotateSecret(scope, key)
        } finally {
            invalidate(connection.id)
        }
    }

    /** Changes a secret's metadata (see [SecretsClient.updateMetadata]) and forgets the connection's cached values. Off the EDT. */
    fun updateMetadata(connection: SecretConnection, scope: SecretScope, key: String, metadata: SecretMetadata): WriteOutcome {
        checkWritesAllowed(connection, scope)
        try {
            return client(connection).updateMetadata(scope, key, metadata)
        } finally {
            invalidate(connection.id)
        }
    }

    /** On-demand details of a secret or folder (see [SecretsClient.secretDetails]); not cached. Off the EDT. */
    fun secretDetails(connection: SecretConnection, scope: SecretScope, key: String?): SecretMetadata? =
        client(connection).secretDetails(scope, key)

    /**
     * What the secret dialogs can change of a secret's metadata (see [SecretsClient.metadataEditor]); null while *Read-only*
     * is on (nothing can be changed then). Off the EDT.
     */
    fun metadataEditor(connection: SecretConnection, scope: SecretScope, key: String?): MetadataEditor? =
        if (writesAllowed(connection)) client(connection).metadataEditor(scope, key) else null

    /** Creates an environment (see [SecretsClient.createEnvironment]) and forgets the connection's cached projects. Off the EDT. */
    fun createEnvironment(connection: SecretConnection, projectId: String, name: String, slug: String): ProviderEnvironment {
        checkWritesAllowed(connection)
        return client(connection).createEnvironment(projectId, name, slug).also { invalidate(connection.id) }
    }

    /** Renames an environment (see [SecretsClient.renameEnvironment]) and forgets the connection's cached values. Off the EDT. */
    fun renameEnvironment(connection: SecretConnection, projectId: String, environment: ProviderEnvironment, name: String, slug: String): ProviderEnvironment {
        checkWritesAllowed(connection)
        try {
            return client(connection).renameEnvironment(projectId, environment, name, slug)
        } finally {
            invalidate(connection.id)
        }
    }

    /** Deletes an environment (see [SecretsClient.deleteEnvironment]) and forgets the connection's cached values. Off the EDT. */
    fun deleteEnvironment(connection: SecretConnection, projectId: String, environment: ProviderEnvironment) {
        checkWritesAllowed(connection)
        try {
            client(connection).deleteEnvironment(projectId, environment)
        } finally {
            invalidate(connection.id)
        }
    }

    /** Forgets cached values of one connection (after sign-in/out) or of all. */
    fun invalidate(connectionId: String? = null) {
        // First, so a read in flight sees the change before or after its write (see cacheIfCurrent)
        if (connectionId == null) allGeneration.incrementAndGet() else generations.computeIfAbsent(connectionId) { AtomicLong() }.incrementAndGet()
        if (connectionId == null) {
            secretCache.clear()
            projectCache.clear()
        } else {
            secretCache.keys.removeIf { it.first == connectionId }
            projectCache.remove(connectionId)
        }
        SecretProvider.all().forEach { runCatching { it.forget(connectionId) } }
    }

    private fun isFresh(at: Long, maxAgeMs: Long?): Boolean = now() - at < (maxAgeMs ?: cacheTtlMs())

    /** How long browsing and editor features reuse fetched values (Settings › Tools › EnvBridge). */
    fun cacheTtlMs(): Long = SecretsAppSettings.getInstance().state.cacheTtlSeconds * 1000L

    private fun now() = System.currentTimeMillis()

    companion object {
        fun getInstance(): SecretsService = service()
    }
}
