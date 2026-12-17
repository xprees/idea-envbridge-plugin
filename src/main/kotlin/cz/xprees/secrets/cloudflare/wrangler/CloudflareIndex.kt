package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer
import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.project.Project
import cz.xprees.secrets.cloudflare.CloudflareClient
import cz.xprees.secrets.cloudflare.CloudflareGrammar
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.ProjectTrust
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The Cloudflare names the Wrangler editor support works with, from **every** Cloudflare connection that has a token (a Cloudflare
 * connection is never the project's binding): accounts, their Secrets Stores with the names of their secrets, and their Workers.
 * A Worker's secret names are read only when an editor asks for that Worker (there can be many Workers), and only for Workers
 * the account listed, so nothing a Wrangler file says goes into a request.
 *
 * Like [KeysIndex]: loaded in the background through [SecretsService]'s memory-only cache, reloaded when the connections change
 * or the snapshot is older than [KeysIndex.refreshIntervalMs]; editor features never wait, they use what is loaded. Names only:
 * Cloudflare has no values to give.
 */
@Service(Service.Level.PROJECT)
class CloudflareIndex(private val project: Project) : Disposable {
    data class Store(val id: String, val name: String, val secrets: Set<String>?)

    /** One account of one connection; [storesReadable] / [workersReadable]: false when the token was refused that listing. */
    data class Account(
        val connection: SecretConnection,
        val id: String,
        val name: String,
        val stores: List<Store>,
        val workers: List<String>,
        val storesReadable: Boolean,
        val workersReadable: Boolean,
    ) {
        fun target(environment: String, label: String) = CloudflareSync.Target(connection, id, environment, label)
    }

    data class Snapshot(val accounts: List<Account>, val loadedAt: Long) {
        /** The accounts a Wrangler file means: the one its `account_id` names, else all. */
        fun accounts(accountId: String?): List<Account> =
            if (accountId.isNullOrBlank()) accounts else accounts.filter { it.id.equals(accountId.trim(), ignoreCase = true) }
    }

    private data class WorkerKey(val connectionId: String, val accountId: String, val script: String)

    private class WorkerSecrets(val names: Set<String>, val at: Long)

    @Volatile
    private var snapshot: Snapshot? = null
    private val loading = AtomicBoolean(false)
    private val workerSecrets = ConcurrentHashMap<WorkerKey, WorkerSecrets>()
    private val workersLoading: MutableSet<WorkerKey> = ConcurrentHashMap.newKeySet()

    init {
        ApplicationManager.getApplication().messageBus.connect(this)
            .subscribe(SecretsAppSettings.TOPIC, SecretsAppSettings.Listener { invalidate() })
    }

    /** The loaded snapshot (may be null or slightly old); starts a reload in the background when needed. Never blocks. */
    fun current(): Snapshot? {
        val current = snapshot
        if (current == null || System.currentTimeMillis() - current.loadedAt > KeysIndex.refreshIntervalMs()) refreshAsync()
        return current
    }

    /** Forgets what is loaded (after a write or a change of connections) and reloads in the background. */
    fun invalidate() {
        snapshot = null
        workerSecrets.clear()
        refreshAsync()
    }

    fun refreshAsync() {
        // Started on its own when a Wrangler file opens: nothing is listed for a project that isn't trusted
        if (project.isDisposed || !ProjectTrust.allowsBackground(project, "Cloudflare index") || !loading.compareAndSet(false, true)) return
        ApplicationManager.getApplication().executeOnPooledThread {
            try {
                val loaded = load()
                val changed = loaded.accounts != snapshot?.accounts
                snapshot = loaded
                if (changed) restartHighlighting()
            } finally {
                loading.set(false)
            }
        }
    }

    /** Loads now on the calling thread (off the EDT), after a running load: for tests and explicit refreshes. */
    fun refreshNow(): Snapshot {
        while (!loading.compareAndSet(false, true)) Thread.sleep(5)
        try {
            return load().also { snapshot = it }
        } finally {
            loading.set(false)
        }
    }

    /**
     * The secret names of the Worker [script] of [account] when they are loaded (and not older than the refresh interval); else
     * null, and they are read in the background (once at a time per Worker). Only Workers the account listed are read.
     */
    fun workerSecrets(account: Account, script: String): Set<String>? {
        if (script !in account.workers) return null
        val key = WorkerKey(account.connection.id, account.id, script)
        val cached = workerSecrets[key]
        if (cached != null && System.currentTimeMillis() - cached.at <= KeysIndex.refreshIntervalMs()) return cached.names
        if (!project.isDisposed && workersLoading.add(key)) {
            ApplicationManager.getApplication().executeOnPooledThread {
                try {
                    if (readWorker(account, script, key) != cached?.names) restartHighlighting()
                } finally {
                    workersLoading.remove(key)
                }
            }
        }
        return cached?.names
    }

    /** Reads the Worker's secret names now (off the EDT): for tests. */
    fun loadWorkerSecretsNow(account: Account, script: String): Set<String>? =
        if (script in account.workers) readWorker(account, script, WorkerKey(account.connection.id, account.id, script)) else null

    private fun readWorker(account: Account, script: String, key: WorkerKey): Set<String>? {
        if (!ProjectTrust.allowsBackground(project, "Worker secret names")) return null
        val scope = SecretScope(account.id, CloudflareGrammar.environment(CloudflareGrammar.WORKER, script), "/")
        val names = runCatching {
            SecretsService.getInstance().secrets(account.connection, scope, maxAgeMs = KeysIndex.refreshIntervalMs()).map { it.key }.toSet()
        }.getOrNull() ?: return null
        workerSecrets[key] = WorkerSecrets(names, System.currentTimeMillis())
        return names
    }

    private fun restartHighlighting() {
        if (!project.isDisposed) DaemonCodeAnalyzer.getInstance(project).restart("EnvBridge: Cloudflare names reloaded")
    }

    /** Off the EDT. Connections without a token, or that fail to list, are left out (the editor stays quiet about them). */
    private fun load(): Snapshot {
        if (!ProjectTrust.allowsBackground(project, "Cloudflare index")) return Snapshot(emptyList(), 0L)
        val service = SecretsService.getInstance()
        val maxAge = KeysIndex.refreshIntervalMs()
        val accounts = SecretsAppSettings.getInstance().connections.filter { it.providerId == CloudflareProvider.ID }.flatMap { connection ->
            if (runCatching { !service.client(connection).hasCredentials() }.getOrDefault(true)) return@flatMap emptyList()
            val projects = runCatching { service.projects(connection, maxAgeMs = maxAge) }.getOrNull() ?: return@flatMap emptyList()
            val refused = CloudflareClient.unreadable[connection.id].orEmpty()
            projects.map { account ->
                val stores = account.environments.mapNotNull { environment ->
                    val (kind, id) = CloudflareGrammar.parseEnvironment(environment.slug) ?: return@mapNotNull null
                    if (kind != CloudflareGrammar.STORE) return@mapNotNull null
                    val names = runCatching {
                        service.secrets(connection, SecretScope(account.id, environment.slug, "/"), maxAgeMs = maxAge).map { it.key }.toSet()
                    }.getOrNull()
                    Store(id, environment.name.removePrefix(CloudflareSync.STORE_NAME_PREFIX), names)
                }
                val workers = account.environments.mapNotNull { environment ->
                    CloudflareGrammar.parseEnvironment(environment.slug)?.takeIf { it.first == CloudflareGrammar.WORKER }?.second
                }
                Account(
                    connection, account.id, account.name, stores, workers,
                    storesReadable = CloudflareClient.unreadableKey(account.id, CloudflareGrammar.STORE) !in refused,
                    workersReadable = CloudflareClient.unreadableKey(account.id, CloudflareGrammar.WORKER) !in refused,
                )
            }
        }
        return Snapshot(accounts, System.currentTimeMillis())
    }

    override fun dispose() = Unit

    companion object {
        fun getInstance(project: Project): CloudflareIndex = project.service()
    }
}
