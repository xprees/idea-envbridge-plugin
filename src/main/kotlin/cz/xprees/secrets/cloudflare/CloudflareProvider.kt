package cz.xprees.secrets.cloudflare

import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.SecretsIcons
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretFolder
import cz.xprees.secrets.core.model.SecretMetadata
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.AuthMethod
import cz.xprees.secrets.core.provider.AuthOption
import cz.xprees.secrets.core.provider.CopyResult
import cz.xprees.secrets.core.provider.KeysIndexScope
import cz.xprees.secrets.core.provider.MetadataEditor
import cz.xprees.secrets.core.provider.MoveResult
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SecretsClient
import cz.xprees.secrets.core.provider.SetupLink
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.provider.SignOutOffer
import cz.xprees.secrets.core.provider.WriteOutcome
import cz.xprees.secrets.core.provider.renameTarget
import cz.xprees.secrets.core.reference.ReferenceGrammar
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import javax.swing.Icon

/**
 * Cloudflare (unofficial integration, not affiliated with Cloudflare, Inc.): **Secrets Store** secrets and **Workers secrets**.
 *
 * Cloudflare is **write-only**: its API returns which secrets exist (names, IDs, scopes, comments, dates; a Worker's secret names
 * and types) but never a value; values reach a Worker only through its runtime bindings. So this provider lists and writes, and
 * never resolves: [readsValues] is false, which makes launches, terminals, `.env` files and varlock leave `cloudflare://`
 * references out with a warning, keeps it out of project binding, and refuses moves and copies out of it.
 *
 * Mapping: a Cloudflare **account** is a project; each Secrets Store (`store:<store ID>`) and each Worker script
 * (`worker:<script>`) is an environment of it; there are no folders. See [CloudflareGrammar] and `docs/DESIGN.md`.
 */
class CloudflareProvider : SecretProvider {
    override val id: String = ID
    override val displayName: String = "Cloudflare"
    override val icon: Icon get() = SecretsIcons.CLOUDFLARE
    override val referenceScheme: String = CloudflareGrammar.SCHEME
    override val referenceGrammar: ReferenceGrammar get() = CloudflareGrammar

    // Stores and Workers are fixed account structure, not something users switch between
    override val switchesEnvironments: Boolean get() = false
    // Its environments are secrets stores and Workers, created and removed in Cloudflare: the environment actions stay off
    override val supportsWrites: Boolean get() = true
    override val readsValues: Boolean get() = false

    override val instancePresets: List<Pair<String, String>> = listOf("Cloudflare API" to API_URL)

    override val authMethods: List<AuthMethod> get() = CloudflareAuthMethods.ALL

    override fun defaultEnvironment(connection: SecretConnection): String = CloudflareGrammar.STORE

    override fun createClient(connection: SecretConnection): SecretsClient = CloudflareClient(connection)

    // Never bound (nothing to read), so the keys index never asks; if it did, only names of the bound place
    override fun keysIndexScope(bound: SecretScope, environments: List<ProviderEnvironment>): KeysIndexScope =
        KeysIndexScope(environments = listOf(bound.environment), folders = null)

    /** The account's Secrets Store page, or the Worker's page, in the Cloudflare dashboard (no I/O). */
    override fun dashboardUrl(connection: SecretConnection, scope: SecretScope?, organizationId: String?, key: String?): String {
        scope ?: return DASHBOARD_URL
        val account = CloudflareHttp.segment(scope.projectId)
        return when (val parsed = CloudflareGrammar.parseEnvironment(scope.environment)) {
            null -> "$DASHBOARD_URL/$account"
            else -> if (parsed.first == CloudflareGrammar.WORKER) {
                "$DASHBOARD_URL/$account/workers/services/view/${CloudflareHttp.segment(parsed.second)}/production/settings"
            } else {
                "$DASHBOARD_URL/$account/secrets-store"
            }
        }
    }

    override fun forget(connectionId: String?) {
        if (connectionId == null) {
            CloudflareClient.notes.clear()
            CloudflareClient.unreadable.clear()
        } else {
            CloudflareClient.notes.remove(connectionId)
            CloudflareClient.unreadable.remove(connectionId)
        }
        // Wrangler login tokens stay in memory across Refresh and writes; Sign Out and a 401 drop them
    }

    override fun listingNote(connection: SecretConnection): String? = CloudflareClient.notes[connection.id]?.takeIf { it.isNotEmpty() }?.joinToString("; ")

    companion object {
        const val ID = "cloudflare"
        const val API_URL = "https://api.cloudflare.com/client/v4"
        const val DASHBOARD_URL = "https://dash.cloudflare.com"

        /** What an API token needs, said wherever access is refused. */
        const val PERMISSIONS_HINT = "The API token needs Account › Secrets Store Read (Edit to change secrets) and Account › Workers Scripts Read " +
            "(Edit to change secrets) for the account; a wrangler login needs the secrets_store:write and workers_scripts:write scopes"

        /** What a `wrangler login` session needs (Wrangler 4.4.0+ asks for both by default). */
        const val SCOPES_HINT = "A wrangler login needs the account:read, secrets_store:write and workers_scripts:write scopes (Wrangler's defaults); " +
            "if you logged in with --scopes, run wrangler login again without it"
    }
}

object CloudflareAuthMethods {
    const val API_TOKEN = "api-token"
    const val WRANGLER = "wrangler-login"
    const val OPTION_API_TOKEN = "apiToken"
    const val OPTION_ACCOUNT_ID = "accountId"
    const val OPTION_WRANGLER_PATH = "wranglerPath"

    private val ACCOUNT_ID = Regex("^[0-9a-fA-F]{32}$")

    private val validAccountId: (String) -> String? =
        { if (ACCOUNT_ID.matches(it.trim())) null else SecretsBundle.message("auth.cloudflare.option.account.invalid") }

    val ALL: List<AuthMethod> = listOf(
        AuthMethod(
            id = API_TOKEN,
            displayName = SecretsBundle.message("auth.cloudflare.token.name"),
            description = SecretsBundle.message("auth.cloudflare.token.description"),
            options = listOf(
                AuthOption(
                    OPTION_ACCOUNT_ID,
                    SecretsBundle.message("auth.cloudflare.option.account.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.cloudflare.option.account.hint"),
                    validate = validAccountId,
                ),
            ),
            secretOptions = listOf(
                AuthOption(
                    OPTION_API_TOKEN,
                    SecretsBundle.message("auth.cloudflare.option.token.label"),
                    hint = SecretsBundle.message("auth.cloudflare.option.token.hint"),
                    validate = { if (it.trim().any(Char::isWhitespace)) SecretsBundle.message("auth.cloudflare.option.token.invalid") else null },
                ),
            ),
            setupLinks = listOf(
                SetupLink.fixed(SecretsBundle.message("auth.link.cloudflare.tokens"), "https://dash.cloudflare.com/profile/api-tokens"),
                SetupLink.fixed(SecretsBundle.message("auth.link.cloudflare.permissions"), "https://developers.cloudflare.com/secrets-store/access-control/"),
            ),
        ),
        AuthMethod(
            id = WRANGLER,
            displayName = SecretsBundle.message("auth.cloudflare.wrangler.name"),
            description = SecretsBundle.message("auth.cloudflare.wrangler.description"),
            options = listOf(
                AuthOption(
                    OPTION_WRANGLER_PATH,
                    SecretsBundle.message("auth.cloudflare.option.wrangler.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.cloudflare.option.wrangler.hint"),
                    validate = {
                        val path = runCatching { java.nio.file.Path.of(it.trim()) }.getOrNull()
                        if (path != null && path.isAbsolute) null else SecretsBundle.message("auth.cloudflare.option.wrangler.invalid")
                    },
                ),
                AuthOption(
                    OPTION_ACCOUNT_ID,
                    SecretsBundle.message("auth.cloudflare.option.account.label"),
                    required = false,
                    hint = SecretsBundle.message("auth.cloudflare.option.account.wrangler.hint"),
                    validate = validAccountId,
                ),
            ),
            setupLinks = listOf(
                SetupLink.fixed(SecretsBundle.message("auth.link.cloudflare.wrangler"), "https://developers.cloudflare.com/workers/wrangler/install-and-update/"),
                SetupLink.fixed(SecretsBundle.message("auth.link.cloudflare.wrangler.login"), "https://developers.cloudflare.com/workers/wrangler/commands/general/#login"),
            ),
        ),
    )
}

/**
 * Where a connection's API token comes from: the token pasted into the connection (kept in the IDE's password storage,
 * [PastedToken]), or the OAuth access token of the user's `wrangler login` session ([WranglerLogin], in memory only). The client
 * is the same for both.
 */
interface CloudflareCredentials {
    fun hasCredentials(): Boolean

    /** The token to send, or [SecretProviderException] (AUTH_REQUIRED / CONFIGURATION). Never log it. */
    fun token(): String

    /** The token for Sign In, which may ask the user (by default [token]). */
    fun signInToken(interaction: SignInInteraction): String = token()

    /** Sign In succeeded with the token of [signInToken]. */
    fun signedIn() {}

    /** A new token after Cloudflare refused [rejected] with 401 (short-lived tokens), or null when there is none. */
    fun renew(rejected: String): String? = null

    /** Forgets what this method keeps (Sign Out). */
    fun forget()

    companion object {
        fun of(connection: SecretConnection): CloudflareCredentials = when (connection.authMethodId) {
            CloudflareAuthMethods.API_TOKEN -> PastedToken(connection)
            CloudflareAuthMethods.WRANGLER -> WranglerLogin(connection)
            else -> throw SecretProviderException(Kind.CONFIGURATION, "Unknown Cloudflare sign-in method '${connection.authMethodId}'")
        }
    }

    /** The API token of the connection's secret option. */
    class PastedToken(private val connection: SecretConnection) : CloudflareCredentials {
        private val slot = CredentialVault.secretOptionSlot(CloudflareAuthMethods.OPTION_API_TOKEN)

        override fun hasCredentials(): Boolean = stored() != null

        override fun token(): String = stored() ?: throw SecretProviderException(
            Kind.AUTH_REQUIRED,
            "Connection '${connection.name}' has no Cloudflare API token; add one in Settings › Tools › EnvBridge",
        )

        override fun forget() = CredentialVault.remove(connection.id, slot)

        private fun stored(): String? = CredentialVault.get(connection.id, slot)?.trim()?.ifEmpty { null }
    }
}

/**
 * [SecretsClient] for one Cloudflare connection. Lists accounts, their Secrets Stores and Workers, and the secrets of each (names
 * and metadata, never values: [SecretEntry.valueHidden]); writes values in request bodies only.
 */
class CloudflareClient(private val connection: SecretConnection) : SecretsClient {
    private val credentials = CloudflareCredentials.of(connection)
    private val api = CloudflareApi(CloudflareHttp(connection.baseUrl, credentials::renew))

    private val accountOption: String? get() = connection.option(CloudflareAuthMethods.OPTION_ACCOUNT_ID)?.trim()

    // ---- Sign-in -------------------------------------------------------------------------------------------------------

    /**
     * API token: checks the token (user-owned, else account-owned when an account ID is set) and that it can see an account.
     * Wrangler login: gets Wrangler's token (offering `wrangler login` when Wrangler isn't logged in) and checks that it can see an
     * account (an OAuth token can't be checked with the API token check).
     */
    override fun signIn(interaction: SignInInteraction): String {
        if (credentials is WranglerLogin) {
            val token = credentials.signInToken(interaction)
            interaction.status(SecretsBundle.message("auth.cloudflare.wrangler.accounts"))
            val accounts = accounts(token)
            if (accounts.isEmpty()) {
                throw SecretProviderException(Kind.CONFIGURATION, "Your wrangler login can't see any Cloudflare account. ${CloudflareProvider.SCOPES_HINT}")
            }
            credentials.signedIn()
            notes.remove(connection.id)
            return "Wrangler login (${accounts.singleOrNull()?.name ?: "${accounts.size} accounts"})"
        }
        interaction.status(SecretsBundle.message("auth.cloudflare.checking"))
        val token = credentials.token()
        val info = verify(token)
        if (!info.status.equals("active", ignoreCase = true)) {
            throw SecretProviderException(Kind.AUTH_REQUIRED, "The Cloudflare API token is ${info.status.ifEmpty { "not active" }}; create a new one")
        }
        val accounts = accounts(token)
        if (accounts.isEmpty()) {
            throw SecretProviderException(Kind.CONFIGURATION, "The API token can't see any Cloudflare account. ${CloudflareProvider.PERMISSIONS_HINT}")
        }
        notes.remove(connection.id)
        val who = accounts.singleOrNull()?.name ?: "${accounts.size} accounts"
        return "API token ${info.id.take(8)}… ($who)"
    }

    private fun verify(token: String): CloudflareApi.TokenInfo = try {
        api.verifyToken(token)
    } catch (e: SecretProviderException) {
        // An account-owned token is checked under its account
        val account = accountOption
        if (account == null || e.kind == Kind.NETWORK || e.kind == Kind.CANCELLED) throw e
        try {
            api.verifyAccountToken(token, account)
        } catch (_: SecretProviderException) {
            throw e
        }
    }

    override fun signOut() {
        credentials.forget()
        notes.remove(connection.id)
    }

    /** Wrangler login: Sign Out leaves Wrangler logged in; `wrangler logout` is offered afterwards, never run without asking. */
    override fun signOutOffer(): SignOutOffer? {
        val wrangler = credentials as? WranglerLogin ?: return null
        return SignOutOffer(
            SecretsBundle.message("auth.cloudflare.wrangler.logout.text"),
            SecretsBundle.message("auth.cloudflare.wrangler.logout.action"),
        ) { wrangler.logout() }
    }

    override fun hasCredentials(): Boolean = credentials.hasCredentials()

    /** The accounts to show: the connection's account when one is set, else every account the token sees. */
    private fun accounts(token: String): List<CloudflareApi.Account> {
        val account = accountOption
        val listed = try {
            api.accounts(token)
        } catch (e: SecretProviderException) {
            if (account == null || e.kind != Kind.FORBIDDEN) throw e
            emptyList()
        }
        if (account == null) return listed
        return listOf(listed.firstOrNull { it.id.equals(account, ignoreCase = true) } ?: CloudflareApi.Account(account, account))
    }

    // ---- Reading -------------------------------------------------------------------------------------------------------

    override fun listProjects(): List<ProviderProject> {
        val token = credentials.token()
        val problems = mutableListOf<String>()
        val refused = mutableSetOf<String>()
        val projects = accounts(token).sortedBy { it.name.lowercase() }.map { account ->
            val stores = optional(problems, "Secrets Stores of ${account.name}", { refused += unreadableKey(account.id, CloudflareGrammar.STORE) }) {
                api.stores(token, account.id)
            }.map { store ->
                ProviderEnvironment(
                    slug = CloudflareGrammar.environment(CloudflareGrammar.STORE, store.id),
                    name = "Secrets Store ${store.name}",
                    metadata = SecretMetadata(description = "Secrets Store ${store.name} (ID ${store.id})"),
                )
            }
            val workers = optional(problems, "Workers of ${account.name}", { refused += unreadableKey(account.id, CloudflareGrammar.WORKER) }) {
                api.scripts(token, account.id)
            }.sortedBy { it.name }.map { script ->
                ProviderEnvironment(slug = CloudflareGrammar.environment(CloudflareGrammar.WORKER, script.name), name = "Worker ${script.name}")
            }
            ProviderProject(id = account.id, name = account.name, slug = account.id, environments = stores + workers, organizationId = account.id)
        }
        notes[connection.id] = problems
        unreadable[connection.id] = refused
        return projects
    }

    /** [read], or nothing with a note when the token may not read it (a missing permission isn't an error for the whole list). */
    private fun <T> optional(problems: MutableList<String>, what: String, forbidden: () -> Unit, read: () -> List<T>): List<T> = try {
        read()
    } catch (e: SecretProviderException) {
        when (e.kind) {
            Kind.FORBIDDEN -> {
                problems += "$what: no permission"
                forbidden()
                emptyList()
            }
            Kind.NOT_FOUND -> emptyList()
            else -> throw e
        }
    }

    // Stores and Workers are flat
    override fun listFolders(scope: SecretScope): List<SecretFolder> = emptyList()

    override fun listSecrets(scope: SecretScope): List<SecretEntry> {
        if (SecretScope.normalizePath(scope.path) != "/") return emptyList()
        val token = credentials.token()
        val (kind, target) = place(scope)
        return if (kind == CloudflareGrammar.STORE) {
            val store = storeId(token, scope.projectId, target)
            api.storeSecrets(token, scope.projectId, store).sortedBy { it.name }.map { secret ->
                SecretEntry(
                    key = secret.name,
                    value = SecretValue(""),
                    comment = secret.comment,
                    path = "/",
                    environment = scope.environment,
                    valueHidden = true,
                    id = secret.id,
                    metadata = metadataOf(secret),
                )
            }
        } else {
            api.workerSecrets(token, scope.projectId, target).sortedBy { it.name }.map { secret ->
                SecretEntry(
                    key = secret.name,
                    value = SecretValue(""),
                    path = "/",
                    environment = scope.environment,
                    valueHidden = true,
                    metadata = if (secret.type == SECRET_TEXT) null else SecretMetadata(tags = mapOf(secret.type to "")),
                )
            }
        }
    }

    private fun metadataOf(secret: CloudflareApi.StoreSecret): SecretMetadata = SecretMetadata(
        description = listOfNotNull(
            secret.status?.takeIf { !it.equals("active", ignoreCase = true) }?.let { "status: $it" },
            "inherits the store's scopes".takeIf { secret.scopes == null },
            secret.created?.let { "created $it" },
            secret.modified?.let { "modified $it" },
        ).joinToString("; "),
        tags = secret.scopes.orEmpty().associateWith { "" },
    )

    /** (kind, target) of the scope's environment, or CONFIGURATION. */
    private fun place(scope: SecretScope): Pair<String, String> = CloudflareGrammar.parseEnvironment(scope.environment)
        ?: throw SecretProviderException(Kind.CONFIGURATION, "\"${scope.environment}\" is no Cloudflare store or Worker; write store:<store> or worker:<worker>")

    /** The ID of the store [target] names: an ID as it is, else a store name (exactly, then ignoring case when that names one). */
    private fun storeId(token: String, accountId: String, target: String): String {
        if (STORE_ID.matches(target)) return target
        val stores = api.stores(token, accountId)
        val matches = stores.filter { it.name == target }.ifEmpty { stores.filter { it.name.equals(target, ignoreCase = true) } }
        if (matches.size > 1) {
            throw SecretProviderException(Kind.CONFIGURATION, "\"$target\" names several Secrets Stores: ${matches.joinToString { "${it.name} (ID ${it.id})" }}; use the ID")
        }
        return matches.singleOrNull()?.id ?: throw SecretProviderException(Kind.NOT_FOUND, "No Secrets Store \"$target\" in account $accountId")
    }

    // ---- Writes --------------------------------------------------------------------------------------------------------

    private fun validName(name: String) {
        if (name.isBlank() || name.any(Char::isWhitespace)) {
            throw SecretProviderException(Kind.CONFIGURATION, "A Cloudflare secret name can't be empty or contain spaces (\"$name\")")
        }
    }

    private fun validValue(value: SecretValue) {
        if (value.isEmpty) throw SecretProviderException(Kind.CONFIGURATION, "Enter a value: Cloudflare doesn't store empty secrets")
        if (value.reveal().toByteArray(StandardCharsets.UTF_8).size > MAX_VALUE_BYTES) {
            throw SecretProviderException(Kind.CONFIGURATION, "A Cloudflare secret's value is at most $MAX_VALUE_BYTES bytes")
        }
    }

    private fun storeSecret(token: String, scope: SecretScope, store: String, key: String): CloudflareApi.StoreSecret =
        api.storeSecrets(token, scope.projectId, store).firstOrNull { it.name == key }
            ?: throw SecretProviderException(Kind.NOT_FOUND, "No secret $key in ${scope.environment}; refresh and try again")

    private fun workerSecret(token: String, scope: SecretScope, script: String, key: String): CloudflareApi.WorkerSecret =
        api.workerSecrets(token, scope.projectId, script).firstOrNull { it.name == key }
            ?: throw SecretProviderException(Kind.NOT_FOUND, "Worker $script has no secret $key; refresh and try again")

    private fun noWorkerComment(comment: String?) {
        if (!comment.isNullOrBlank()) throw SecretProviderException(Kind.CONFIGURATION, "Workers secrets have no comment; leave it empty")
    }

    /** Scopes of [metadata] (its tags that are Cloudflare scopes); none selected: null, the store's scopes. */
    private fun scopesOf(metadata: SecretMetadata?): List<String>? =
        metadata?.tags?.keys?.filter { it in CloudflareApi.SCOPES }?.takeIf { it.isNotEmpty() }

    override fun createSecret(scope: SecretScope, key: String, value: SecretValue, comment: String): WriteOutcome =
        createSecret(scope, key, value, comment, null)

    override fun createSecret(scope: SecretScope, key: String, value: SecretValue, comment: String, metadata: SecretMetadata?): WriteOutcome {
        validName(key)
        validValue(value)
        val token = credentials.token()
        val (kind, target) = place(scope)
        if (kind == CloudflareGrammar.STORE) {
            val store = storeId(token, scope.projectId, target)
            if (api.storeSecrets(token, scope.projectId, store).any { it.name == key }) {
                throw SecretProviderException(Kind.CONFIGURATION, "${scope.environment} already has a secret $key; edit it instead")
            }
            api.createStoreSecret(token, scope.projectId, store, key, value.reveal(), comment.trim(), scopesOf(metadata))
        } else {
            noWorkerComment(comment)
            if (api.workerSecrets(token, scope.projectId, target).any { it.name == key }) {
                throw SecretProviderException(Kind.CONFIGURATION, "Worker $target already has a secret $key; edit it instead")
            }
            api.putWorkerSecret(token, scope.projectId, target, key, value.reveal())
        }
        return WriteOutcome.APPLIED
    }

    /**
     * Sets a new value (an empty one keeps the current value of a Secrets Store secret: Cloudflare never shows it) and the
     * comment. Cloudflare can't rename: a store secret is duplicated under [newKey] (keeping its value) and the old one deleted;
     * a Worker secret needs the value to put under the new name.
     */
    override fun updateSecret(scope: SecretScope, key: String, value: SecretValue, comment: String?, newKey: String?): WriteOutcome {
        val rename = renameTarget(key, newKey)?.also(::validName)
        if (!value.isEmpty) validValue(value)
        val token = credentials.token()
        val (kind, target) = place(scope)
        if (kind == CloudflareGrammar.STORE) {
            val store = storeId(token, scope.projectId, target)
            val secrets = api.storeSecrets(token, scope.projectId, store)
            val secret = secrets.firstOrNull { it.name == key }
                ?: throw SecretProviderException(Kind.NOT_FOUND, "No secret $key in ${scope.environment}; refresh and try again")
            if (rename != null) {
                if (secrets.any { it.name == rename }) {
                    throw SecretProviderException(Kind.CONFIGURATION, "${scope.environment} already has a secret $rename; choose another name")
                }
                val copy = api.duplicateStoreSecret(token, scope.projectId, store, secret.id, rename, comment ?: secret.comment, secret.scopes)
                    ?: storeSecret(token, scope, store, rename)
                if (!value.isEmpty) api.editStoreSecret(token, scope.projectId, store, copy.id, rename, value = value.reveal())
                try {
                    api.deleteStoreSecret(token, scope.projectId, store, secret.id, key)
                } catch (e: SecretProviderException) {
                    throw SecretProviderException(e.kind, "$rename was created, but $key couldn't be deleted (delete it yourself): ${e.message}")
                }
                return WriteOutcome.APPLIED
            }
            if (value.isEmpty && comment == null) {
                throw SecretProviderException(Kind.CONFIGURATION, "Enter a new value or comment: Cloudflare never shows a secret's value, so an empty value keeps it")
            }
            api.editStoreSecret(token, scope.projectId, store, secret.id, key, value = value.reveal().takeIf { it.isNotEmpty() }, comment = comment?.trim())
        } else {
            noWorkerComment(comment)
            if (value.isEmpty) {
                throw SecretProviderException(Kind.CONFIGURATION, "Enter the new value: Cloudflare never shows a Worker secret's value")
            }
            val secrets = api.workerSecrets(token, scope.projectId, target)
            val secret = secrets.firstOrNull { it.name == key }
                ?: throw SecretProviderException(Kind.NOT_FOUND, "Worker $target has no secret $key; refresh and try again")
            if (secret.type != SECRET_TEXT) {
                throw SecretProviderException(Kind.CONFIGURATION, "$key is a ${secret.type} binding, not a text secret; change it with Wrangler")
            }
            if (rename != null && secrets.any { it.name == rename }) {
                throw SecretProviderException(Kind.CONFIGURATION, "Worker $target already has a secret $rename; choose another name")
            }
            api.putWorkerSecret(token, scope.projectId, target, rename ?: key, value.reveal())
            if (rename != null) {
                try {
                    api.deleteWorkerSecret(token, scope.projectId, target, key)
                } catch (e: SecretProviderException) {
                    throw SecretProviderException(e.kind, "$rename was saved, but $key couldn't be deleted (delete it yourself): ${e.message}")
                }
            }
        }
        return WriteOutcome.APPLIED
    }

    override fun deleteSecret(scope: SecretScope, key: String): WriteOutcome {
        val token = credentials.token()
        val (kind, target) = place(scope)
        if (kind == CloudflareGrammar.STORE) {
            val store = storeId(token, scope.projectId, target)
            api.deleteStoreSecret(token, scope.projectId, store, storeSecret(token, scope, store, key).id, key)
        } else {
            workerSecret(token, scope, target, key)
            api.deleteWorkerSecret(token, scope.projectId, target, key)
        }
        return WriteOutcome.APPLIED
    }

    /** A Secrets Store secret's scopes are picked from Cloudflare's list; a Worker secret has no metadata to edit. */
    override fun metadataEditor(scope: SecretScope, key: String?): MetadataEditor? {
        val (kind, target) = place(scope)
        if (kind != CloudflareGrammar.STORE) return null
        val current = key?.let {
            val token = credentials.token()
            SecretMetadata(tags = storeSecret(token, scope, storeId(token, scope.projectId, target), it).scopes.orEmpty().associateWith { "" })
        } ?: SecretMetadata()
        return MetadataEditor(current, tagChoices = CloudflareApi.SCOPES, note = SecretsBundle.message("cloudflare.scopes.note"))
    }

    override fun updateMetadata(scope: SecretScope, key: String, metadata: SecretMetadata): WriteOutcome {
        val (kind, target) = place(scope)
        if (kind != CloudflareGrammar.STORE) throw SecretProviderException(Kind.CONFIGURATION, "Workers secrets have no scopes")
        val token = credentials.token()
        val store = storeId(token, scope.projectId, target)
        val secret = storeSecret(token, scope, store, key)
        api.editStoreSecret(token, scope.projectId, store, secret.id, key, setScopes = true, scopes = scopesOf(metadata))
        return WriteOutcome.APPLIED
    }

    /**
     * *Sync to Cloudflare…*: adds and overwrites [writes] and removes [deletes] in the store or Worker of [scope], each row with its
     * own outcome (see [CloudflareSyncWriter]); new store secrets get [options]' comment and scopes. Throws only when nothing can
     * be tried (no token, an unknown store). Call through [cz.xprees.secrets.core.resolve.SecretsService.write].
     */
    fun sync(scope: SecretScope, writes: List<CloudflareSync.Write>, deletes: List<String>, options: CloudflareSync.Options): List<CloudflareSync.Outcome> {
        val token = credentials.token()
        val (kind, target) = place(scope)
        val writer = CloudflareSyncWriter(api, token, scope.projectId)
        return if (kind == CloudflareGrammar.STORE) {
            writer.store(storeId(token, scope.projectId, target), writes, deletes, options)
        } else {
            writer.worker(target, writes, deletes)
        }
    }

    override fun moveSecrets(source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope, overwrite: Boolean): MoveResult =
        throw SecretProviderException(Kind.CONFIGURATION, MOVE_REFUSED)

    override fun copySecrets(source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope): CopyResult =
        throw SecretProviderException(Kind.CONFIGURATION, MOVE_REFUSED)

    companion object {
        const val SECRET_TEXT = "secret_text"

        /** Cloudflare's limit for a Secrets Store value (64 KiB). */
        const val MAX_VALUE_BYTES = 65_536

        private val STORE_ID = Regex("^[0-9a-f]{32}$")

        const val MOVE_REFUSED = "Cloudflare never returns secret values, so its secrets can't be moved or copied; set the value again where it should go"

        /** What the last listing of each connection couldn't read (permissions), for the tool window's note. */
        val notes = ConcurrentHashMap<String, List<String>>()

        /**
         * What the last listing of each connection was refused, as [unreadableKey]s: the Wrangler editor support stays quiet about
         * stores or Workers it couldn't see rather than calling them unknown.
         */
        val unreadable = ConcurrentHashMap<String, Set<String>>()

        /** `<account ID>/store` or `<account ID>/worker`. */
        fun unreadableKey(accountId: String, kind: String) = "$accountId/$kind"
    }
}
