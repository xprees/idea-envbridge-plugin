package cz.xprees.secrets.cloudflare

import com.intellij.openapi.project.Project
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * *Sync to Cloudflare…*: pushes secrets from a readable source (an environment or folder of another provider, some of its
 * secrets, or a `.env` file) into a Secrets Store or a Worker's secrets.
 *
 * Cloudflare never returns values, so the comparison ([diff]) is by **name** only: a name missing in Cloudflare is *added*
 * (ticked), one that exists is offered for *overwriting* (unticked: its value there is unknown), and one only in Cloudflare is
 * offered for *deleting* (unticked, and [run] asks again before deleting). Values are read from the source when the sync runs
 * ([SyncSource.values]), go only into request bodies, and are dropped when it is done; nothing here logs, shows or keeps them.
 */
object CloudflareSync {
    /** Scopes given to Secrets Store secrets the sync creates, unless the user picks others. */
    val DEFAULT_SCOPES = listOf("workers")

    /** Store secrets created per request. */
    const val STORE_BATCH = 50

    enum class NameCase { KEEP, UPPER, LOWER }

    /**
     * How a source key becomes a Cloudflare name: [stripPrefix] is removed when the key starts with it (and is longer), the rest
     * is cased by [case], then [addPrefix] goes in front (as typed).
     */
    data class NameMapping(val stripPrefix: String = "", val addPrefix: String = "", val case: NameCase = NameCase.KEEP) {
        fun map(key: String): String {
            val stripped = if (stripPrefix.isNotEmpty() && key.startsWith(stripPrefix) && key.length > stripPrefix.length) key.substring(stripPrefix.length) else key
            val cased = when (case) {
                NameCase.KEEP -> stripped
                NameCase.UPPER -> stripped.uppercase(Locale.ROOT)
                NameCase.LOWER -> stripped.lowercase(Locale.ROOT)
            }
            return addPrefix + cased
        }
    }

    /** A key of the source; [problem] says why it can't be synced (its value can't be read), or null. Never a value. */
    data class SourceKey(val key: String, val problem: String? = null)

    /** A secret that exists in the target; [writable] is false for bindings Wrangler manages (a Worker's `secret_key`). */
    data class TargetSecret(val name: String, val writable: Boolean = true)

    enum class Action { ADD, OVERWRITE, DELETE }

    /**
     * One row of the comparison: [sourceKey] (null for a secret only in Cloudflare) becomes [name]. [problem]: why the row can't
     * be synced (it is then never selected).
     */
    data class Row(val sourceKey: String?, val name: String, val action: Action, val selected: Boolean, val problem: String? = null) {
        val enabled: Boolean get() = problem == null
    }

    /**
     * The rows for syncing [source] into a place that has [target], with names mapped by [mapping]: adds first (in the source's
     * order, ticked), overwrites (unticked), then secrets only in Cloudflare (unticked; left out when [includeOnlyInCloudflare] is
     * false, as for a selection of secrets). Names are compared exactly, as Cloudflare does.
     */
    fun diff(source: List<SourceKey>, target: List<TargetSecret>, mapping: NameMapping, includeOnlyInCloudflare: Boolean = true): List<Row> {
        val existing = target.associateBy { it.name }
        val keys = source.distinctBy { it.key }
        val mapped = keys.map { it to mapping.map(it.key) }
        val sources = mapped.groupBy({ it.second }, { it.first.key })
        val rows = mapped.map { (key, name) ->
            val there = existing[name]
            val action = if (there == null) Action.ADD else Action.OVERWRITE
            val problem = key.problem
                ?: nameProblem(name)
                ?: sources[name].orEmpty().takeIf { it.size > 1 }?.let { "${it.joinToString(" and ")} would all become $name" }
                ?: if (there != null && !there.writable) BINDING_NOT_WRITABLE else null
            Row(key.key, name, action, selected = problem == null && action == Action.ADD, problem = problem)
        }
        val onlyThere = if (!includeOnlyInCloudflare) emptyList() else target.filter { it.name !in sources }.sortedBy { it.name }.map {
            Row(null, it.name, Action.DELETE, selected = false, problem = if (it.writable) null else BINDING_NOT_WRITABLE)
        }
        return rows.filter { it.action == Action.ADD } + rows.filter { it.action == Action.OVERWRITE } + onlyThere
    }

    /** Why [name] can't be a Cloudflare secret's name, or null. */
    fun nameProblem(name: String): String? = when {
        name.isBlank() -> "the name would be empty"
        name.any(Char::isWhitespace) -> "\"$name\" contains whitespace, which Cloudflare doesn't allow"
        else -> null
    }

    const val BINDING_NOT_WRITABLE = "a secret_key binding (managed by Wrangler); not changed here"

    // ---- Applying ------------------------------------------------------------------------------------------------------

    /** A secret to add or overwrite with [value]. [toString] never shows the value. */
    class Write(val name: String, val action: Action, val value: SecretValue) {
        init {
            require(action != Action.DELETE)
        }

        override fun toString() = "Write($name, $action)"
    }

    /** What new Secrets Store secrets get (Workers secrets have neither): [scopes] null inherits the store's. */
    data class Options(val comment: String = "", val scopes: List<String>? = DEFAULT_SCOPES)

    /** What happened to one row: [error] null when it was done. Never holds a value. */
    data class Outcome(val name: String, val action: Action, val error: String? = null) {
        val ok: Boolean get() = error == null
    }

    /** What a sync did; [refused] when it wrote nothing at all (read-only, nothing selected, a declined confirmation). */
    data class Report(val target: String, val outcomes: List<Outcome> = emptyList(), val refused: String? = null) {
        val added: List<String> get() = done(Action.ADD)
        val overwritten: List<String> get() = done(Action.OVERWRITE)
        val deleted: List<String> get() = done(Action.DELETE)
        val failed: List<Outcome> get() = outcomes.filter { !it.ok }

        private fun done(action: Action) = outcomes.filter { it.ok && it.action == action }.map { it.name }

        /** One line for a notification: counts only, no names or values. */
        fun summary(): String = "${added.size} added, ${overwritten.size} overwritten, ${deleted.size} deleted, ${failed.size} failed"

        /** The failures, one per line (`NAME: reason`); the reasons never contain values. */
        fun failureDetails(): String = failed.joinToString("\n") { "${it.name}: ${it.error}" }
    }

    /** Where to sync to: a store (`store:<id>`) or Worker (`worker:<script>`) of an account; [label] names it (`store:<name>`). */
    data class Target(val connection: SecretConnection, val accountId: String, val environment: String, val label: String = environment) {
        val scope: SecretScope get() = SecretScope(accountId, environment)

        val isWorker: Boolean get() = CloudflareGrammar.parseEnvironment(environment)?.first == CloudflareGrammar.WORKER
    }

    /** The target for [environment] of [accountId], labelled `store:<name>` (rather than the store's ID) or `worker:<script>`. */
    fun target(connection: SecretConnection, accountId: String, environment: ProviderEnvironment): Target {
        val kind = CloudflareGrammar.parseEnvironment(environment.slug)?.first
        val label = if (kind == CloudflareGrammar.STORE) "${CloudflareGrammar.STORE}:${environment.name.removePrefix(STORE_NAME_PREFIX)}" else environment.slug
        return Target(connection, accountId, environment.slug, label)
    }

    /** How [CloudflareClient.listProjects] names a store environment. */
    const val STORE_NAME_PREFIX = "Secrets Store "

    /** A source of keys (when the dialog opens) and values (only when the sync runs). */
    interface SyncSource {
        /** What the source is, for titles and messages. */
        val label: String

        /** Whether this is a whole place (so names only in Cloudflare mean something: they can be offered for deleting). */
        val complete: Boolean

        /** The source's keys, with why a key can't be synced. Off the EDT; reads no value it keeps. */
        fun keys(): List<SourceKey>

        /** The current values of [keys] (missing ones are left out). Off the EDT, at sync time; don't keep the result. */
        fun values(keys: Set<String>): Map<String, SecretValue>
    }

    /** The secrets that exist in [target] now (names only: Cloudflare has no values to give). Off the EDT. */
    fun targetSecrets(target: Target): List<TargetSecret> =
        SecretsService.getInstance().secrets(target.connection, target.scope, fresh = true).map { entry ->
            // A Worker's non-text bindings are tagged with their type; a store secret's tags are its scopes
            TargetSecret(entry.key, writable = !target.isWorker || entry.metadata?.tags.isNullOrEmpty())
        }

    /** Whether writing to [target] needs the production confirmation (by its environment or its label, `worker:prod-api`). */
    fun needsProductionConfirmation(project: Project?, target: Target): Boolean =
        ProdGuard.needsConfirmation(project, target.environment) || ProdGuard.needsConfirmation(project, target.label)

    /** Why nothing may be written to Cloudflare now (*Read-only*), or null. The writes refuse as well. */
    fun refusal(connection: SecretConnection): String? =
        if (!SecretsService.getInstance().writesAllowed(connection)) READ_ONLY else null

    const val READ_ONLY = "Read-only is on (Settings › Tools › EnvBridge): nothing was synced"

    /**
     * Syncs the selected, enabled [rows] from [source] to [target]: refuses while *Read-only* is on, asks [confirmDelete] (with the
     * number of deletions) when any row deletes and [confirmProduction] for a production target, then reads the values from the
     * source and writes. One failed row doesn't stop the others. Blocking: off the EDT, or under a modal progress.
     */
    fun run(
        project: Project?,
        target: Target,
        rows: List<Row>,
        source: SyncSource,
        options: Options = Options(),
        confirmDelete: (Int) -> Boolean,
        confirmProduction: () -> Boolean,
    ): Report {
        refusal(target.connection)?.let { return Report(target.label, refused = it) }
        val chosen = rows.filter { it.selected && it.enabled }
        if (chosen.isEmpty()) return Report(target.label, refused = "Nothing selected to sync")
        val deletes = chosen.filter { it.action == Action.DELETE }
        if (deletes.isNotEmpty() && !confirmDelete(deletes.size)) return Report(target.label, refused = "Cancelled: nothing was synced")
        if (needsProductionConfirmation(project, target) && !confirmProduction()) return Report(target.label, refused = "Cancelled: nothing was synced")

        val toWrite = chosen.filter { it.action != Action.DELETE && it.sourceKey != null }
        // Read now, used for this sync only, dropped when this returns
        val values = try {
            source.values(toWrite.mapNotNull { it.sourceKey }.toSet())
        } catch (e: SecretProviderException) {
            return Report(target.label, refused = "Couldn't read ${source.label}: ${e.message}")
        }
        val missing = mutableListOf<Outcome>()
        val writes = toWrite.mapNotNull { row ->
            val value = values[row.sourceKey]
            if (value == null) {
                missing += Outcome(row.name, row.action, "${row.sourceKey} is no longer in ${source.label}")
                null
            } else {
                Write(row.name, row.action, value)
            }
        }
        val outcomes = try {
            SecretsService.getInstance().write(target.connection, target.scope) { client ->
                val cloudflare = client as? CloudflareClient ?: throw SecretProviderException(Kind.CONFIGURATION, "${target.connection.name} is no Cloudflare connection")
                cloudflare.sync(target.scope, writes, deletes.map { it.name }, options)
            }
        } catch (e: SecretProviderException) {
            // Nothing was written (the token, the store or Worker): every row failed for the same reason
            val reason = CloudflareHttp.redacted(e.message ?: e.kind.name, writes.map { it.value.reveal() })
            writes.map { Outcome(it.name, it.action, reason) } + deletes.map { Outcome(it.name, Action.DELETE, reason) }
        }
        return Report(target.label, missing + outcomes)
    }

    /** Why [value] can't be stored in Cloudflare, or null. Never repeats the value. */
    fun valueProblem(value: SecretValue): String? = when {
        value.isEmpty -> "the value is empty; Cloudflare doesn't store empty secrets"
        value.reveal().toByteArray(StandardCharsets.UTF_8).size > CloudflareClient.MAX_VALUE_BYTES -> "the value is larger than Cloudflare's 64 KiB"
        else -> null
    }
}

/**
 * The writes of one sync, against one store or Worker of [accountId]: what [CloudflareClient.sync] runs. Each row gets its own
 * outcome; error texts are Cloudflare's messages with every value of the sync masked out.
 */
internal class CloudflareSyncWriter(private val api: CloudflareApi, private val token: String, private val accountId: String) {
    private fun Throwable.reason(values: Collection<String>): String =
        CloudflareHttp.redacted((this as? SecretProviderException)?.message ?: message ?: javaClass.simpleName, values)

    private fun unknownOutcome(e: SecretProviderException) = e.kind == Kind.NETWORK || e.kind == Kind.CANCELLED

    /**
     * Secrets Store: new secrets in batches (one `POST` with a list; a failed batch is retried one by one for those still
     * missing), overwrites as one `PATCH` of the value each (comment and scopes stay), deletions by ID.
     */
    fun store(storeId: String, writes: List<CloudflareSync.Write>, deletes: List<String>, options: CloudflareSync.Options): List<CloudflareSync.Outcome> {
        val all = writes.map { it.value.reveal() }
        val outcomes = mutableListOf<CloudflareSync.Outcome>()
        val current = api.storeSecrets(token, accountId, storeId).associateBy { it.name }

        val adds = mutableListOf<CloudflareSync.Write>()
        for (write in writes) {
            val problem = CloudflareSync.valueProblem(write.value)
                ?: when {
                    write.action == CloudflareSync.Action.ADD && write.name in current -> "${write.name} exists now (created since the comparison); not overwritten"
                    write.action == CloudflareSync.Action.OVERWRITE && write.name !in current -> "${write.name} no longer exists; compare again"
                    else -> null
                }
            when {
                problem != null -> outcomes += CloudflareSync.Outcome(write.name, write.action, problem)
                write.action == CloudflareSync.Action.ADD -> adds += write
                else -> outcomes += CloudflareSync.Outcome(write.name, write.action, runCatching {
                    api.editStoreSecret(token, accountId, storeId, current.getValue(write.name).id, write.name, value = write.value.reveal())
                }.exceptionOrNull()?.reason(all))
            }
        }

        val comment = options.comment.trim()
        for (batch in adds.chunked(CloudflareSync.STORE_BATCH)) {
            val created = try {
                api.createStoreSecrets(token, accountId, storeId, batch.map { CloudflareApi.NewStoreSecret(it.name, it.value.reveal(), comment, options.scopes) })
                null
            } catch (e: SecretProviderException) {
                e
            }
            if (created == null) {
                batch.forEach { outcomes += CloudflareSync.Outcome(it.name, CloudflareSync.Action.ADD) }
                continue
            }
            if (unknownOutcome(created)) {
                val reason = created.reason(all)
                batch.forEach { outcomes += CloudflareSync.Outcome(it.name, CloudflareSync.Action.ADD, "$reason (it may or may not have been created)") }
                continue
            }
            // The batch was refused: try each secret on its own, so one bad name or value doesn't fail the others
            val now = runCatching { api.storeSecrets(token, accountId, storeId).map { it.name }.toSet() }.getOrNull()
            for (write in batch) {
                if (now != null && write.name in now) {
                    outcomes += CloudflareSync.Outcome(write.name, CloudflareSync.Action.ADD, "the batch request failed (${created.reason(all)}), but ${write.name} exists now; check it")
                    continue
                }
                outcomes += CloudflareSync.Outcome(write.name, CloudflareSync.Action.ADD, runCatching {
                    api.createStoreSecret(token, accountId, storeId, write.name, write.value.reveal(), comment, options.scopes)
                }.exceptionOrNull()?.reason(all))
            }
        }

        for (name in deletes) {
            val secret = current[name]
            outcomes += CloudflareSync.Outcome(name, CloudflareSync.Action.DELETE, if (secret == null) null else runCatching {
                api.deleteStoreSecret(token, accountId, storeId, secret.id, name)
            }.exceptionOrNull()?.reason(all))
        }
        return outcomes
    }

    /**
     * Worker: every change in one `PATCH …/secrets-bulk` per [CloudflareApi.BULK_LIMIT] operations, so the Worker gets one new
     * version instead of one per secret. A refused bulk request is retried secret by secret (`PUT` / `DELETE`) to tell which
     * one Cloudflare refuses.
     */
    fun worker(script: String, writes: List<CloudflareSync.Write>, deletes: List<String>): List<CloudflareSync.Outcome> {
        val all = writes.map { it.value.reveal() }
        val outcomes = mutableListOf<CloudflareSync.Outcome>()
        val current = api.workerSecrets(token, accountId, script).associate { it.name to it.type }

        val ops = mutableListOf<Pair<String, CloudflareSync.Write?>>()
        for (write in writes) {
            val type = current[write.name]
            val problem = CloudflareSync.valueProblem(write.value)
                ?: when {
                    write.action == CloudflareSync.Action.ADD && type != null -> "${write.name} exists now (created since the comparison); not overwritten"
                    write.action == CloudflareSync.Action.OVERWRITE && type == null -> "${write.name} no longer exists; compare again"
                    type != null && type != CloudflareClient.SECRET_TEXT -> CloudflareSync.BINDING_NOT_WRITABLE
                    else -> null
                }
            if (problem != null) outcomes += CloudflareSync.Outcome(write.name, write.action, problem) else ops += write.name to write
        }
        for (name in deletes) {
            val type = current[name]
            when {
                // Already gone: nothing to do
                type == null -> outcomes += CloudflareSync.Outcome(name, CloudflareSync.Action.DELETE)
                type != CloudflareClient.SECRET_TEXT -> outcomes += CloudflareSync.Outcome(name, CloudflareSync.Action.DELETE, CloudflareSync.BINDING_NOT_WRITABLE)
                else -> ops += name to null
            }
        }

        for (batch in ops.chunked(CloudflareApi.BULK_LIMIT)) {
            val puts = batch.mapNotNull { (name, write) -> write?.let { name to it.value.reveal() } }.toMap()
            val removes = batch.filter { it.second == null }.map { it.first }
            val failure = try {
                api.bulkWorkerSecrets(token, accountId, script, puts, removes)
                null
            } catch (e: SecretProviderException) {
                e
            }
            fun outcome(name: String, write: CloudflareSync.Write?, error: String?) =
                CloudflareSync.Outcome(name, write?.action ?: CloudflareSync.Action.DELETE, error)
            when {
                failure == null -> batch.forEach { (name, write) -> outcomes += outcome(name, write, null) }
                unknownOutcome(failure) -> {
                    val reason = failure.reason(all)
                    batch.forEach { (name, write) -> outcomes += outcome(name, write, "$reason (it may or may not have been saved)") }
                }
                else -> batch.forEach { (name, write) ->
                    val error = runCatching {
                        if (write == null) api.deleteWorkerSecret(token, accountId, script, name) else api.putWorkerSecret(token, accountId, script, name, write.value.reveal())
                    }.exceptionOrNull()?.reason(all)
                    outcomes += outcome(name, write, error)
                }
            }
        }
        return outcomes
    }
}
