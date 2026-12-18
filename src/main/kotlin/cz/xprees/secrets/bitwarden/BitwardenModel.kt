package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SignInInteraction
import java.util.concurrent.ConcurrentHashMap

/** A personal folder; [name] is decrypted and may contain `/` (Bitwarden's nested folders). */
data class BwFolder(val id: String, val name: String)

/** An organization's collection; [name] is decrypted and may contain `/` (nested collections). */
data class BwCollection(val id: String, val organizationId: String, val name: String)

data class BwOrganization(val id: String, val name: String)

/** A custom field: type 0 text, 1 hidden, 2 boolean, 3 linked (no value of its own). [value] is plain; never log it. */
data class BwField(val name: String, val value: String?, val type: Int) {
    override fun toString(): String = "BwField(name=$name, type=$type)"

    companion object {
        const val TEXT = 0
        const val HIDDEN = 1
        const val BOOLEAN = 2
        const val LINKED = 3
    }
}

/** A login's built-in values, plain. [uris] in order (the first is what `uri` reads). Never log them. */
data class BwLogin(val username: String?, val password: String?, val totp: String?, val uris: List<String>) {
    override fun toString(): String = "BwLogin(uris=${uris.size})"
}

/**
 * A vault item (cipher) as read and decrypted. [type]: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key. [fields] are all
 * custom fields in their stored order (linked ones too, so positions match the stored item). [problem] says why an item that
 * is listed couldn't be decrypted (its values are then empty and reading it fails with that message). Deleted (trashed) items
 * are never part of a vault.
 */
data class BwCipher(
    val id: String,
    val organizationId: String?,
    val folderId: String?,
    val collectionIds: List<String>,
    val type: Int,
    val name: String,
    val notes: String?,
    val login: BwLogin?,
    val fields: List<BwField>,
    val revisionDate: String? = null,
    val problem: String? = null,
    /** False when an organization lets this user use but not see the item's password (Bitwarden's "hide passwords"). */
    val viewPassword: Boolean = true,
) {
    override fun toString(): String = "BwCipher(id=$id, type=$type, org=$organizationId, fields=${fields.size})"

    companion object {
        const val LOGIN = 1
        const val SECURE_NOTE = 2
    }
}

/** The values every item may have besides its custom fields, by the key references use. Login-only ones say so. */
enum class BwBuiltin(val key: String, val loginOnly: Boolean) {
    USERNAME("username", true),
    PASSWORD("password", true),
    TOTP("totp", true),
    URI("uri", true),
    NOTES("notes", false),
    ;

    companion object {
        fun of(key: String): BwBuiltin? = entries.firstOrNull { it.key == key }
    }
}

/** Everything a sync returned, decrypted: what listings, references and the keys index read. Values included; never log it. */
class BwVault(
    val account: String,
    val folders: List<BwFolder>,
    val collections: List<BwCollection>,
    val organizations: List<BwOrganization>,
    val ciphers: List<BwCipher>,
    /** Items, folders or organizations that couldn't be decrypted, in words (never values), for the tool window. */
    val problems: List<String> = emptyList(),
) {
    override fun toString(): String = "BwVault(folders=${folders.size}, collections=${collections.size}, ciphers=${ciphers.size})"
}

/** A new item: a login named [name] whose password is [password], in a folder, or in an organization's collections. */
data class BwNewItem(
    val name: String,
    val password: String,
    val notes: String?,
    val folderId: String?,
    val organizationId: String?,
    val collectionIds: List<String>,
) {
    override fun toString(): String = "BwNewItem(name=$name, folder=$folderId, org=$organizationId)"
}

/**
 * A read-modify-write of one item, read fresh from the server ([BitwardenBackend.edit]). The changes touch only what they
 * name; everything else of the stored item is kept as it was read. Positions are those of [BwCipher.fields] of [item].
 */
interface BwItemEdit {
    /** The item as read, decrypted. */
    val item: BwCipher

    /** Sets a built-in value; null clears it (a URI is then removed). Login-only values on another item type: CONFIGURATION. */
    fun setBuiltin(builtin: BwBuiltin, value: String?)

    /** Adds a custom field ([BwField.HIDDEN] for new secrets). */
    fun addField(name: String, value: String, type: Int)

    fun setFieldValue(index: Int, value: String)

    fun renameField(index: Int, name: String)

    fun removeField(index: Int)
}

/**
 * Where a Bitwarden connection reads from and writes to: the native client of the Bitwarden API, or the `bw` CLI. Both give
 * the same decrypted [BwVault], so the mapping onto projects, folders and keys ([BitwardenTree]) is the same. Every call blocks
 * and throws [SecretProviderException].
 */
interface BitwardenBackend {
    /** Signs in (asking for the master password, 2FA codes…) and unlocks; returns the account (email). */
    fun signIn(interaction: SignInInteraction): String

    /** Forgets the session (tokens, the decrypted user key, the CLI's session). */
    fun signOut()

    fun hasCredentials(): Boolean

    /**
     * Called before a read that the vault kept in memory ([BitwardenVaultMemory]) could answer: a backend that locks the vault
     * after a while ([BitwardenVaultLock]) forgets that vault once it is locked, so the read fails as locked. By default nothing.
     */
    fun checkLock() {}

    /**
     * Something that changes whenever the vault does, asked cheaply (the API's `/accounts/revision-date`), or null when the
     * backend has nothing cheaper than [loadVault].
     */
    fun revision(): String?

    /** Syncs and decrypts the whole vault. */
    fun loadVault(): BwVault

    /** Reads the item [cipherId] fresh, for a change. */
    fun edit(cipherId: String): BwItemEdit

    /** Saves [edit] (the whole item, with the changed values re-encrypted; refused when the item changed meanwhile). */
    fun save(edit: BwItemEdit)

    /** Creates an item; returns its ID. */
    fun create(item: BwNewItem): String

    /** The web vault's address, for "Open in dashboard". */
    val webVaultUrl: String?
}

/**
 * The decrypted vault of each connection, in memory only (like the secrets cache; values included, never persisted), so a
 * launch resolving many references, the tool window and the keys index share one sync. [BitwardenClient] checks the
 * backend's [BitwardenBackend.revision] before reusing it for fresh reads. Forgotten on sign-out, after every write and when
 * `SecretsService` forgets its cache.
 */
object BitwardenVaultMemory {
    class Entry(val vault: BwVault, val revision: String?, val checkedAt: Long)

    private val entries = ConcurrentHashMap<String, Entry>()

    fun get(key: String): Entry? = entries[key]

    fun put(key: String, entry: Entry) {
        entries[key] = entry
    }

    /** Every vault in memory (for questions answered without a connection, see [BitwardenProvider.createdSecretLocation]). */
    fun vaults(): List<BwVault> = entries.values.map { it.vault }

    /** Marks [key]'s vault as checked now (its revision didn't change). */
    fun touch(key: String) {
        entries.computeIfPresent(key) { _, e -> Entry(e.vault, e.revision, System.currentTimeMillis()) }
    }

    /** Forgets [connectionId]'s vaults (every connection when null). */
    fun forget(connectionId: String?) {
        if (connectionId == null) entries.clear() else entries.keys.removeIf { it == connectionId || it.startsWith("$connectionId\u0000") }
    }
}
