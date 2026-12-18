package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.SecretsIcons
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretFolder
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.AuthMethod
import cz.xprees.secrets.core.provider.AuthOption
import cz.xprees.secrets.core.provider.CopyResult
import cz.xprees.secrets.core.provider.KeysIndexScope
import cz.xprees.secrets.core.provider.MoveResult
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SecretsClient
import cz.xprees.secrets.core.provider.SetupLink
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.provider.WriteOutcome
import cz.xprees.secrets.core.provider.renameTarget
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.varlock.VarlockItemSearch
import cz.xprees.secrets.bitwarden.BitwardenTree.Companion.Target
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import javax.swing.Icon

/**
 * Bitwarden and Vaultwarden (unofficial integration, not affiliated with Bitwarden): the vault is one project, folders and
 * collections and their items are folders, and an item's values are its secrets (see [BitwardenGrammar] and [BitwardenTree]).
 * Read and written through the native client of the Bitwarden API ([BitwardenNative]), or through the Bitwarden CLI the user
 * installed ([BitwardenCli]).
 */
class BitwardenProvider : SecretProvider {
    override val id: String = ID
    override val displayName: String = "Bitwarden"
    override val icon: Icon get() = SecretsIcons.BITWARDEN

    // The vault's single environment is not something users switch between
    override val switchesEnvironments: Boolean get() = false
    // ... nor one that can be created, renamed or deleted: the environment actions stay off (SecretProvider defaults)

    override val referenceScheme: String = "bw"
    override val referenceGrammar: ReferenceGrammar get() = BitwardenGrammar
    override val supportsWrites: Boolean get() = true

    // Folders, collections and items are found by ID, else by name, exactly and then ignoring case when unique
    override val namesIgnoreCase: Boolean get() = true

    override val instancePresets: List<Pair<String, String>> = listOf(
        "Bitwarden cloud (US)" to BitwardenUrls.US,
        "Bitwarden cloud (EU)" to BitwardenUrls.EU,
    )

    override val authMethods: List<AuthMethod> get() = BitwardenAuthMethods.ALL

    override fun defaultEnvironment(connection: SecretConnection): String = ENVIRONMENT

    override fun createClient(connection: SecretConnection): SecretsClient = BitwardenClient(connection)

    /**
     * Only the bound folder or item and what is below it. The whole vault comes from one sync, shared with launches and the
     * tool window ([BitwardenVaultMemory]), so indexing doesn't sync again while the vault's revision is unchanged.
     */
    override fun keysIndexScope(bound: SecretScope, environments: List<ProviderEnvironment>): KeysIndexScope = KeysIndexScope.boundFolder(bound)

    /** The web vault, opened at the item the scope names when the last sync knows it (no I/O: called on the EDT). */
    override fun dashboardUrl(connection: SecretConnection, scope: SecretScope?, organizationId: String?, key: String?): String {
        val base = BitwardenUrls.of(connection.baseUrl).webVault
        val item = scope?.let { s ->
            BitwardenVaultMemory.get(connection.id)?.let { runCatching { BitwardenTree(it.vault).item(s.path) }.getOrNull() }
        }
        return "$base/#/vault" + (item?.let { "?itemId=" + URLEncoder.encode(it.id, StandardCharsets.UTF_8) }.orEmpty())
    }

    /**
     * A secret created at the root, or in a folder or collection, becomes the login item `<path>/<key>`, its value in the
     * item's `password` (Bitwarden's primary secret, what `bw get password` reads). Whether a path is a folder is taken from
     * the last sync of any connection (this has no connection and does no I/O); otherwise the path is taken as an item.
     */
    override fun createdSecretLocation(scope: SecretScope, key: String): Pair<String, String> {
        val path = SecretScope.normalizePath(scope.path)
        val folder = path == "/" || BitwardenVaultMemory.vaults().any { vault ->
            runCatching { BitwardenTree(vault).let { it.isContainerPath(path) && it.item(path) == null } }.getOrDefault(false)
        }
        return if (folder) (if (path == "/") "/$key" else "$path/$key") to BwBuiltin.PASSWORD.key else path to key
    }

    override fun forget(connectionId: String?) = BitwardenVaultMemory.forget(connectionId)

    override fun listingNote(connection: SecretConnection): String? {
        val problems = BitwardenVaultMemory.get(connection.id)?.vault?.problems.orEmpty()
        if (problems.isEmpty()) return null
        return problems.take(3).joinToString("; ") + if (problems.size > 3) "; and ${problems.size - 3} more" else ""
    }

    companion object {
        const val ID = "bitwarden"

        /** The vault is the only project of a connection. */
        const val PROJECT = "vault"

        /** Bitwarden has no environments: the vault has this one. */
        const val ENVIRONMENT = "default"
    }
}

object BitwardenAuthMethods {
    const val PASSWORD = "password"
    const val API_KEY = "api-key"
    const val SSO = "sso"
    const val CLI_PASSWORD = "cli-password"
    const val CLI_API_KEY = "cli-api-key"
    const val CLI_SSO = "cli-sso"

    /** The methods that run the Bitwarden CLI ([BitwardenCli]); the others use the native client ([BitwardenNative]). */
    val CLI_METHODS = setOf(CLI_PASSWORD, CLI_API_KEY, CLI_SSO)

    const val OPTION_EMAIL = "email"
    const val OPTION_CLIENT_ID = "clientId"
    const val OPTION_CLIENT_SECRET = "clientSecret"
    const val OPTION_SSO_IDENTIFIER = "ssoIdentifier"
    const val OPTION_BW_PATH = "bwPath"

    /** When the native client locks the vault: `never`, `restart` or idle minutes ([BitwardenVaultLock]). Not a secret. */
    const val OPTION_LOCK = "lock"

    private val CLI_LINK = SetupLink(SecretsBundle.message("auth.link.bitwarden.cli")) { _ -> "https://bitwarden.com/help/cli/" }

    private val API_KEY_LINK = SetupLink(SecretsBundle.message("auth.link.bitwarden.apikey")) { base ->
        "${BitwardenUrls.of(base).webVault}/#/settings/security/security-keys"
    }

    /**
     * *Lock the vault*, the same instance in every native method (its value survives switching between them). Changing it keeps
     * the session: the next use stores the session with or without the user key ([BitwardenNative]).
     */
    private val LOCK_OPTION = AuthOption(
        OPTION_LOCK,
        SecretsBundle.message("auth.bitwarden.option.lock.label"),
        required = false,
        hint = SecretsBundle.message("auth.bitwarden.option.lock.hint"),
        validate = BitwardenVaultLock::validate,
        keepsSession = true,
    )

    val ALL: List<AuthMethod> = listOf(
        AuthMethod(
            id = PASSWORD,
            displayName = SecretsBundle.message("auth.bitwarden.password.name"),
            description = SecretsBundle.message("auth.bitwarden.password.description"),
            options = listOf(
                AuthOption(OPTION_EMAIL, SecretsBundle.message("auth.bitwarden.option.email.label"), validate = ::validateEmail),
                LOCK_OPTION,
            ),
        ),
        AuthMethod(
            id = API_KEY,
            displayName = SecretsBundle.message("auth.bitwarden.apikey.name"),
            description = SecretsBundle.message("auth.bitwarden.apikey.description"),
            options = listOf(
                AuthOption(
                    OPTION_EMAIL,
                    SecretsBundle.message("auth.bitwarden.option.email.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.bitwarden.option.email.hint"),
                    validate = ::validateEmail,
                ),
                LOCK_OPTION,
            ),
            secretOptions = listOf(
                AuthOption(
                    OPTION_CLIENT_ID,
                    SecretsBundle.message("auth.bitwarden.option.clientId.label"),
                    validate = { if (it.trim().startsWith("user.")) null else SecretsBundle.message("auth.bitwarden.option.clientId.invalid") },
                ),
                AuthOption(OPTION_CLIENT_SECRET, SecretsBundle.message("auth.bitwarden.option.clientSecret.label")),
            ),
            setupLinks = listOf(API_KEY_LINK),
        ),
        AuthMethod(
            id = SSO,
            displayName = SecretsBundle.message("auth.bitwarden.sso.name"),
            description = SecretsBundle.message("auth.bitwarden.sso.description"),
            options = listOf(
                AuthOption(
                    OPTION_SSO_IDENTIFIER,
                    SecretsBundle.message("auth.bitwarden.option.ssoIdentifier.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.bitwarden.option.ssoIdentifier.hint"),
                ),
                LOCK_OPTION,
            ),
        ),
        AuthMethod(
            id = CLI_PASSWORD,
            displayName = SecretsBundle.message("auth.bitwarden.cli.password.name"),
            description = SecretsBundle.message("auth.bitwarden.cli.password.description"),
            options = listOf(
                AuthOption(OPTION_EMAIL, SecretsBundle.message("auth.bitwarden.option.email.label"), validate = ::validateEmail),
                bwPathOption(),
            ),
            setupLinks = listOf(CLI_LINK),
        ),
        AuthMethod(
            id = CLI_API_KEY,
            displayName = SecretsBundle.message("auth.bitwarden.cli.apikey.name"),
            description = SecretsBundle.message("auth.bitwarden.cli.apikey.description"),
            options = listOf(bwPathOption()),
            secretOptions = listOf(
                AuthOption(
                    OPTION_CLIENT_ID,
                    SecretsBundle.message("auth.bitwarden.option.clientId.label"),
                    validate = { if (it.trim().startsWith("user.")) null else SecretsBundle.message("auth.bitwarden.option.clientId.invalid") },
                ),
                AuthOption(OPTION_CLIENT_SECRET, SecretsBundle.message("auth.bitwarden.option.clientSecret.label")),
            ),
            setupLinks = listOf(CLI_LINK, API_KEY_LINK),
        ),
        AuthMethod(
            id = CLI_SSO,
            displayName = SecretsBundle.message("auth.bitwarden.cli.sso.name"),
            description = SecretsBundle.message("auth.bitwarden.cli.sso.description"),
            options = listOf(
                AuthOption(
                    OPTION_SSO_IDENTIFIER,
                    SecretsBundle.message("auth.bitwarden.option.ssoIdentifier.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.bitwarden.option.cliSsoIdentifier.hint"),
                ),
                bwPathOption(),
            ),
            setupLinks = listOf(CLI_LINK),
        ),
    )

    private fun bwPathOption() = AuthOption(
        OPTION_BW_PATH,
        SecretsBundle.message("auth.bitwarden.option.bwPath.label"),
        required = false,
        hint = SecretsBundle.message("auth.bitwarden.option.bwPath.hint"),
    )

    private fun validateEmail(value: String): String? =
        if ('@' in value.trim()) null else SecretsBundle.message("auth.bitwarden.option.email.invalid")
}

/**
 * [SecretsClient] for one Bitwarden connection. Reads map the synced vault ([BitwardenTree]); writes are read-modify-write of
 * one item ([BwItemEdit]): only the values a change names are re-encrypted, everything else of the item is saved as it was.
 */
class BitwardenClient(private val connection: SecretConnection, backendOverride: BitwardenBackend? = null) : SecretsClient, VarlockItemSearch {
    private val backend: BitwardenBackend by lazy {
        backendOverride ?: when (connection.authMethodId) {
            BitwardenAuthMethods.PASSWORD, BitwardenAuthMethods.API_KEY, BitwardenAuthMethods.SSO -> BitwardenNative(connection)
            in BitwardenAuthMethods.CLI_METHODS -> BitwardenCli(connection)
            else -> throw SecretProviderException(Kind.CONFIGURATION, "Unknown sign-in method '${connection.authMethodId}'")
        }
    }

    override fun signIn(interaction: SignInInteraction): String {
        val account = backend.signIn(interaction)
        BitwardenVaultMemory.forget(connection.id)
        return account
    }

    override fun signOut() {
        backend.signOut()
        BitwardenVaultMemory.forget(connection.id)
    }

    override fun hasCredentials(): Boolean = backend.hasCredentials()

    /** Raises a weak KDF to 600,000 PBKDF2 rounds and signs in again ([BitwardenNative.upgradeKdf]); native methods only. */
    fun upgradeKdf(interaction: SignInInteraction): String {
        val native = backend as? BitwardenNative
            ?: throw SecretProviderException(Kind.CONFIGURATION, "The password hashing upgrade is offered for the built-in sign-in methods only")
        try {
            return native.upgradeKdf(interaction)
        } finally {
            BitwardenVaultMemory.forget(connection.id)
        }
    }

    /**
     * The decrypted vault, synced once and shared ([BitwardenVaultMemory]): reused for a few seconds (a launch resolving many
     * references), and after that, for [fresh] reads, as long as the vault's revision date is unchanged; other reads take it
     * as it is for a while longer, like the shared cache.
     */
    private fun vault(fresh: Boolean): BwVault {
        fun usable(entry: BitwardenVaultMemory.Entry?): Boolean {
            entry ?: return false
            val age = System.currentTimeMillis() - entry.checkedAt
            return age < REUSE_MS || !fresh && age < BROWSE_MS
        }
        // An idle vault lock that passed its deadline forgets the vault first: a missed timer tick never serves it
        backend.checkLock()
        BitwardenVaultMemory.get(connection.id)?.takeIf(::usable)?.let { return it.vault }
        synchronized(locks.computeIfAbsent(connection.id) { Any() }) {
            val entry = BitwardenVaultMemory.get(connection.id)
            if (usable(entry)) return entry!!.vault
            val revision = backend.revision()
            if (entry != null && revision != null && revision == entry.revision) {
                BitwardenVaultMemory.touch(connection.id)
                return entry.vault
            }
            val vault = backend.loadVault()
            BitwardenVaultMemory.put(connection.id, BitwardenVaultMemory.Entry(vault, revision, System.currentTimeMillis()))
            return vault
        }
    }

    private fun tree(fresh: Boolean) = BitwardenTree(vault(fresh))

    /** varlock's `bwp(query, field=…)`: bw's item search across the whole vault ([BitwardenTree.varlockField]). */
    override fun varlockItemField(query: String, field: String, fresh: Boolean): String? = tree(fresh).varlockField(query, field)

    override fun listProjects(): List<ProviderProject> {
        val vault = vault(fresh = false)
        val environments = listOf(ProviderEnvironment(slug = BitwardenProvider.ENVIRONMENT, name = BitwardenProvider.ENVIRONMENT))
        val name = "Vault" + vault.account.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
        return listOf(ProviderProject(id = BitwardenProvider.PROJECT, name = name, slug = BitwardenProvider.PROJECT, environments = environments))
    }

    override fun listFolders(scope: SecretScope): List<SecretFolder> = tree(fresh = false).folders(scope.path)

    override fun listSecrets(scope: SecretScope): List<SecretEntry> = listSecrets(scope, fresh = true)

    override fun listSecrets(scope: SecretScope, fresh: Boolean): List<SecretEntry> = tree(fresh).secrets(scope)

    // ---- Writes --------------------------------------------------------------------------------------------------------

    private fun requireItem(tree: BitwardenTree, path: String): BwCipher {
        val normalized = SecretScope.normalizePath(path)
        if (normalized == "/" || tree.isContainerPath(normalized) && tree.item(normalized) == null) {
            throw SecretProviderException(Kind.CONFIGURATION, "$normalized holds items, not secrets: choose an item (in Bitwarden a secret is a value of an item)")
        }
        return tree.item(normalized) ?: throw SecretProviderException(Kind.NOT_FOUND, "No item $normalized in the Bitwarden vault; refresh and try again")
    }

    /** Edits the item [cipherId] (read fresh) with [change] and saves it. */
    private fun edit(cipherId: String, change: (BwItemEdit) -> Unit) {
        val edit = backend.edit(cipherId)
        change(edit)
        try {
            backend.save(edit)
        } finally {
            BitwardenVaultMemory.forget(connection.id)
        }
    }

    private fun requireTarget(item: BwCipher, key: String): Target =
        BitwardenTree.target(item, key) ?: throw SecretProviderException(Kind.NOT_FOUND, "Item \"${item.name}\" has no \"$key\"; refresh and try again")

    /**
     * At the root or in a folder or collection: creates the login item named [key] with [value] as its password (and [comment]
     * as its notes) there; refused when an item of that name exists. In an item: sets the empty built-in value [key], or adds
     * the hidden custom field [key]; refused when the item already has a value of that name. A [comment] is added to the
     * item's notes as `key: comment`.
     */
    override fun createSecret(scope: SecretScope, key: String, value: SecretValue, comment: String): WriteOutcome {
        val tree = tree(fresh = true)
        val path = SecretScope.normalizePath(scope.path)
        if (path == "/" || tree.isContainerPath(path) && tree.item(path) == null) {
            val container = tree.containerFor(path)
            if (path != "/" && container == null) {
                throw SecretProviderException(Kind.NOT_FOUND, "No folder or collection $path in the Bitwarden vault; create it in Bitwarden first")
            }
            if (tree.itemsIn(container).any { it.name.equals(key, ignoreCase = true) }) {
                throw SecretProviderException(
                    Kind.CONFIGURATION,
                    "${if (path == "/") "The vault's root" else path} already has an item called \"$key\". To add a value to it, choose the folder ${if (path == "/") "" else path}/$key",
                )
            }
            try {
                backend.create(
                    BwNewItem(
                        name = key,
                        password = value.reveal(),
                        notes = comment.ifBlank { null },
                        folderId = container?.takeIf { !it.isCollection }?.id,
                        organizationId = container?.organizationId,
                        collectionIds = listOfNotNull(container?.takeIf { it.isCollection }?.id),
                    ),
                )
            } finally {
                BitwardenVaultMemory.forget(connection.id)
            }
            return WriteOutcome.APPLIED
        }
        val item = requireItem(tree, path)
        edit(item.id) { edit ->
            when (val target = BitwardenTree.target(edit.item, key)) {
                is Target.Builtin -> {
                    if (BitwardenTree.rawValue(edit.item, target) != null) {
                        throw SecretProviderException(Kind.CONFIGURATION, "Item \"${edit.item.name}\" already has a $key; edit it instead")
                    }
                    edit.setBuiltin(target.builtin, value.reveal())
                }
                is Target.Field -> throw SecretProviderException(
                    Kind.CONFIGURATION,
                    "Item \"${edit.item.name}\" already has a field \"$key\" (names must be unique within an item for bw:// references); edit that one instead",
                )
                null -> {
                    if (BwBuiltin.of(key) != null) {
                        throw SecretProviderException(Kind.CONFIGURATION, "\"$key\" is a login's built-in value and \"${edit.item.name}\" isn't a login; choose another name")
                    }
                    edit.addField(key, value.reveal(), BwField.HIDDEN)
                }
            }
            if (comment.isNotBlank() && key != BwBuiltin.NOTES.key) {
                val notes = edit.item.notes.orEmpty()
                edit.setBuiltin(BwBuiltin.NOTES, (if (notes.isEmpty()) "" else "$notes\n") + "$key: $comment")
            }
        }
        return WriteOutcome.APPLIED
    }

    /**
     * Changes the value; a [comment] that isn't null replaces the item's notes (every value's comment). A [newKey] renames a
     * custom field in the same save; built-in values (username, password, TOTP, URI, notes) keep their names.
     */
    override fun updateSecret(scope: SecretScope, key: String, value: SecretValue, comment: String?, newKey: String?): WriteOutcome {
        val rename = renameTarget(key, newKey)
        val item = requireItem(tree(fresh = true), scope.path)
        edit(item.id) { edit ->
            val target = requireTarget(edit.item, key)
            if (rename != null) {
                if (target is Target.Builtin) {
                    throw SecretProviderException(
                        Kind.CONFIGURATION,
                        "\"$key\" is a built-in value of item \"${edit.item.name}\" and keeps its name; add a field \"$rename\" with New Secret instead",
                    )
                }
                if (BitwardenTree.target(edit.item, rename) != null || rename in BitwardenTree.builtinKeys(edit.item)) {
                    throw SecretProviderException(
                        Kind.CONFIGURATION,
                        "Item \"${edit.item.name}\" already has \"$rename\" (names must be unique within an item for bw:// references); choose another name",
                    )
                }
            }
            when (target) {
                is Target.Builtin -> edit.setBuiltin(target.builtin, value.reveal())
                is Target.Field -> {
                    edit.setFieldValue(target.index, value.reveal())
                    rename?.let { edit.renameField(target.index, it) }
                }
            }
            if (comment != null && key != BwBuiltin.NOTES.key && comment != edit.item.notes.orEmpty()) edit.setBuiltin(BwBuiltin.NOTES, comment)
        }
        return WriteOutcome.APPLIED
    }

    /** Removes the custom field, or clears the built-in value. Items themselves are never deleted. */
    override fun deleteSecret(scope: SecretScope, key: String): WriteOutcome {
        val tree = tree(fresh = true)
        if (tree.isContainerPath(scope.path) && tree.item(scope.path) == null) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "EnvBridge doesn't delete Bitwarden items, only their values; delete the item \"$key\" in Bitwarden",
            )
        }
        val item = requireItem(tree, scope.path)
        edit(item.id) { edit ->
            when (val target = requireTarget(edit.item, key)) {
                is Target.Builtin -> edit.setBuiltin(target.builtin, null)
                is Target.Field -> edit.removeField(target.index)
            }
        }
        return WriteOutcome.APPLIED
    }

    /**
     * Copies the values into the destination item (one save; with [overwrite], a value of the same name there is replaced),
     * then removes them from the source item (a second save). Nothing is removed unless the copy was saved; a failed removal is
     * reported in [MoveResult.notRemoved]. Stored values are copied (a TOTP seed, not its current code). Organization items
     * stay in their collections.
     */
    override fun moveSecrets(source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope, overwrite: Boolean): MoveResult {
        val keys = secrets.map { it.key }.distinct()
        val (from, to) = endpoints(source, destination)
        if (from.id == to.id || keys.isEmpty()) return MoveResult(keys)
        val values = sourceValues(from.id, keys).mapValues { (key, value) -> value ?: throw unreadable(key) }
        copyInto(to.id, values, overwrite, failOnConflict = true)
        return try {
            edit(from.id) { edit ->
                val targets = keys.mapNotNull { key -> BitwardenTree.target(edit.item, key) }
                // Fields by descending index, so removing one doesn't move the next
                targets.filterIsInstance<Target.Field>().sortedByDescending { it.index }.forEach { edit.removeField(it.index) }
                targets.filterIsInstance<Target.Builtin>().forEach { edit.setBuiltin(it.builtin, null) }
            }
            MoveResult(keys)
        } catch (e: SecretProviderException) {
            if (e.kind == Kind.CANCELLED) throw e
            MoveResult(emptyList(), notRemoved = keys.associateWith { e.message ?: e.kind.name })
        }
    }

    /** Copies stored values (a TOTP seed, not its code) into the destination item in one save; a name taken there fails. */
    override fun copySecrets(source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope): CopyResult {
        val keys = secrets.map { it.key }.distinct()
        val (from, to) = endpoints(source, destination)
        if (from.id == to.id) return CopyResult(emptyList(), failed = keys.associateWith { "it is already in this item" })
        val failed = LinkedHashMap<String, String>()
        val values = LinkedHashMap<String, Pair<String, Int>>()
        sourceValues(from.id, keys).forEach { (key, value) -> if (value == null) failed[key] = "its value can't be read" else values[key] = value }
        if (values.isEmpty()) return CopyResult(emptyList(), failed = failed)
        val conflicts = copyInto(to.id, values, overwrite = false, failOnConflict = false)
        conflicts.forEach { failed[it] = "\"${to.name}\" already has it" }
        return CopyResult(values.keys.filter { it !in conflicts }, failed = failed)
    }

    private fun endpoints(source: SecretScope, destination: SecretScope): Pair<BwCipher, BwCipher> {
        val tree = tree(fresh = true)
        val to = SecretScope.normalizePath(destination.path)
        if (to == "/" || tree.isContainerPath(to) && tree.item(to) == null) {
            throw SecretProviderException(Kind.CONFIGURATION, "Choose an item as the destination: in Bitwarden a secret is a value of an item")
        }
        return requireItem(tree, source.path) to requireItem(tree, to)
    }

    /** The stored value and field type of each of [keys] in the item, read fresh; null when it can't be read (hidden, missing). */
    private fun sourceValues(cipherId: String, keys: List<String>): Map<String, Pair<String, Int>?> {
        val item = backend.edit(cipherId).item
        return keys.associateWith { key ->
            val target = BitwardenTree.target(item, key) ?: throw SecretProviderException(Kind.NOT_FOUND, "Item \"${item.name}\" has no \"$key\"; refresh and try again")
            if (BitwardenTree.hidden(item, target)) return@associateWith null
            val value = BitwardenTree.rawValue(item, target) ?: return@associateWith null
            value to when (target) {
                is Target.Field -> target.field.type
                is Target.Builtin -> if (target.builtin == BwBuiltin.PASSWORD || target.builtin == BwBuiltin.TOTP) BwField.HIDDEN else BwField.TEXT
            }
        }
    }

    /**
     * Writes [values] into the item [cipherId] in one save: a built-in value or field of that name gets the value (only with
     * [overwrite] when it has one), else a custom field is added. Returns the names left out because they were taken; with
     * [failOnConflict] those fail the whole write before anything is saved.
     */
    private fun copyInto(cipherId: String, values: Map<String, Pair<String, Int>>, overwrite: Boolean, failOnConflict: Boolean): Set<String> {
        var conflicts = emptySet<String>()
        edit(cipherId) { edit ->
            conflicts = values.keys.filterTo(LinkedHashSet()) { key ->
                val target = BitwardenTree.target(edit.item, key)
                target != null && (target is Target.Field || BitwardenTree.rawValue(edit.item, target) != null) && !overwrite
            }
            if (conflicts.isNotEmpty() && failOnConflict) {
                throw SecretProviderException(
                    Kind.CONFIGURATION,
                    "Item \"${edit.item.name}\" already has ${conflicts.joinToString { "\"$it\"" }}; nothing was moved. Tick Overwrite to replace their values",
                )
            }
            for ((key, entry) in values) {
                if (key in conflicts) continue
                val (value, type) = entry
                when (val target = BitwardenTree.target(edit.item, key)) {
                    is Target.Builtin -> edit.setBuiltin(target.builtin, value)
                    is Target.Field -> edit.setFieldValue(target.index, value)
                    null -> {
                        if (BwBuiltin.of(key) != null) {
                            throw SecretProviderException(Kind.CONFIGURATION, "\"$key\" is a login's built-in value and \"${edit.item.name}\" isn't a login")
                        }
                        edit.addField(key, value, type)
                    }
                }
            }
        }
        return conflicts
    }

    private fun unreadable(key: String) = SecretProviderException(Kind.FORBIDDEN, "The value of \"$key\" can't be read (hidden by the organization), so it can't be moved")

    companion object {
        /** A sync is reused this long without asking anything (a launch resolving many references). */
        const val REUSE_MS = 10_000L

        /** Browsing (the tool window, the keys index) reuses a sync this long before checking the revision. */
        const val BROWSE_MS = 10 * 60_000L

        private val locks = ConcurrentHashMap<String, Any>()
    }
}
