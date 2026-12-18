package cz.xprees.secrets.bitwarden

import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.components.serviceIfCreated
import com.intellij.util.concurrency.AppExecutorUtil
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.SecretsService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * The opt-in vault lock of the native Bitwarden client ([BitwardenNative]), set per connection by the *Lock the vault* option
 * ([BitwardenAuthMethods.OPTION_LOCK]):
 *
 * - `never` (the default, also an empty value): the decrypted user key is stored with the session in the IDE's password storage,
 *   like Bitwarden's "stay unlocked"; nothing here is used.
 * - `restart`: the user key is kept in memory only ([keep]), so it is gone when the IDE closes; the stored session (tokens,
 *   user ID, email) then only needs the master password to unlock again.
 * - a number of minutes: as `restart`, and the key is also wiped once the vault was not used for that long.
 *
 * Keys are kept per connection ID with the time they were last used ([key] refreshes it). A timer on the application's
 * scheduled executor locks a connection once its idle time has passed; [key] also checks the deadline itself, so a late or
 * missed tick never leaves a vault unlocked. Locking wipes the key bytes and forgets the connection's decrypted vault
 * ([BitwardenNative.forgetMemory]) and its cached values. Nothing of it is logged or written anywhere.
 */
object BitwardenVaultLock {
    /** What the *Lock the vault* option says. */
    sealed class Policy {
        /** The key is stored with the session (today's behaviour). */
        data object Never : Policy()

        /** The key is kept in memory only, until the IDE closes or Sign Out. */
        data object Restart : Policy()

        /** In memory only, and wiped after [minutes] without use. */
        data class Idle(val minutes: Int) : Policy()

        /** Whether the key stays out of the password storage. */
        val inMemory: Boolean get() = this != Never

        val idleMs: Long? get() = (this as? Idle)?.minutes?.let { it * 60_000L }
    }

    const val NEVER = "never"
    const val RESTART = "restart"
    const val MAX_MINUTES = 1440

    /**
     * The policy an option value says: empty or `never` is [Policy.Never], `restart` [Policy.Restart], a whole number of minutes
     * (1–[MAX_MINUTES]) [Policy.Idle]. Anything else (only a hand-edited settings file has it) locks on restart: never less
     * than the user asked for.
     */
    fun parse(value: String?): Policy {
        val v = value?.trim()?.lowercase().orEmpty()
        return when {
            v.isEmpty() || v == NEVER -> Policy.Never
            v == RESTART -> Policy.Restart
            else -> v.toIntOrNull()?.takeIf { it in 1..MAX_MINUTES }?.let { Policy.Idle(it) } ?: Policy.Restart
        }
    }

    /** Why [value] is not a valid option value, for the connection dialog; null when it is. */
    fun validate(value: String): String? {
        val v = value.trim().lowercase()
        if (v == NEVER || v == RESTART) return null
        return if (v.toIntOrNull() in 1..MAX_MINUTES) null else SecretsBundle.message("auth.bitwarden.option.lock.invalid", MAX_MINUTES.toString())
    }

    fun policy(connection: SecretConnection): Policy = parse(connection.option(BitwardenAuthMethods.OPTION_LOCK))

    /** Milliseconds now; replaced by tests, which move time on instead of sleeping. */
    @Volatile
    internal var clock: () -> Long = System::currentTimeMillis

    private class Unlocked(val key: SymmetricKey, val userId: String, @Volatile var idleMs: Long?, @Volatile var lastUsed: Long) {
        @Volatile var timer: ScheduledFuture<*>? = null

        override fun toString() = "Unlocked(idleMs=$idleMs)"
    }

    private val unlocked = ConcurrentHashMap<String, Unlocked>()

    /**
     * Keeps [key] in memory as [connectionId]'s unlocked user key (of the account [userId]) under [policy], used now. A different
     * key kept before is wiped.
     */
    fun keep(connectionId: String, userId: String, key: SymmetricKey, policy: Policy) {
        val entry = Unlocked(key, userId, policy.idleMs, clock())
        val previous = unlocked.put(connectionId, entry)
        previous?.timer?.cancel(false)
        if (previous != null && previous.key !== key) previous.key.wipe()
        lifetime()
        schedule(connectionId, entry)
    }

    /**
     * [connectionId]'s unlocked user key, or null when the vault is locked: none is kept, it belongs to another account than
     * [userId] (when given), or [policy]'s idle time has passed since its last use (it is then locked now). Otherwise the key's
     * last use becomes now.
     */
    fun key(connectionId: String, userId: String?, policy: Policy): SymmetricKey? {
        val entry = unlocked[connectionId] ?: return null
        if (userId != null && entry.userId != userId) return null
        val now = clock()
        val idle = policy.idleMs
        if (idle != null && now - entry.lastUsed >= idle) {
            lock(connectionId)
            return null
        }
        entry.lastUsed = now
        if (entry.idleMs != idle) {
            entry.idleMs = idle
            schedule(connectionId, entry)
        }
        return entry.key
    }

    /** Whether a key is kept for [connectionId] (not checking its deadline). */
    fun isUnlocked(connectionId: String): Boolean = unlocked.containsKey(connectionId)

    /**
     * Drops [connectionId]'s key from memory without wiping it, because the session now holds it in the password storage
     * (the option was set back to `never`).
     */
    fun release(connectionId: String) {
        unlocked.remove(connectionId)?.timer?.cancel(false)
    }

    /** Locks [connectionId]: wipes its key and forgets its decrypted vault and cached values. */
    fun lock(connectionId: String) {
        val entry = unlocked.remove(connectionId) ?: return
        entry.timer?.cancel(false)
        entry.key.wipe()
        BitwardenNative.forgetMemory(connectionId)
        runCatching { ApplicationManager.getApplication()?.serviceIfCreated<SecretsService>()?.invalidate(connectionId) }
    }

    /** Locks every connection whose idle time has passed (what the timer does; tests call it as a tick). */
    fun lockIdle() {
        val now = clock()
        for ((id, entry) in unlocked) {
            val idle = entry.idleMs ?: continue
            if (now - entry.lastUsed >= idle) lock(id)
        }
    }

    /** Wipes every kept key (the IDE closes, the plugin is unloaded, or everything in memory is forgotten). */
    fun lockAll() {
        for (id in unlocked.keys.toList()) {
            val entry = unlocked.remove(id) ?: continue
            entry.timer?.cancel(false)
            entry.key.wipe()
        }
    }

    /** Checks [entry] when its idle time would end, and again later while it keeps being used. */
    private fun schedule(connectionId: String, entry: Unlocked) {
        entry.timer?.cancel(false)
        entry.timer = null
        val idle = entry.idleMs ?: return
        val delay = (entry.lastUsed + idle - clock()).coerceIn(1_000L, idle)
        entry.timer = AppExecutorUtil.getAppScheduledExecutorService().schedule({ expire(connectionId, entry) }, delay, TimeUnit.MILLISECONDS)
    }

    private fun expire(connectionId: String, entry: Unlocked) {
        if (unlocked[connectionId] !== entry) return
        val idle = entry.idleMs ?: return
        if (clock() - entry.lastUsed >= idle) lock(connectionId) else schedule(connectionId, entry)
    }

    /** Makes sure [Lifetime] exists, so the keys are wiped when the application (or the plugin) goes away. */
    private fun lifetime() {
        runCatching { ApplicationManager.getApplication()?.service<Lifetime>() }
    }

    /** Wipes the kept keys and cancels their timers when disposed. */
    @Service(Service.Level.APP)
    class Lifetime : Disposable {
        override fun dispose() = lockAll()
    }
}
