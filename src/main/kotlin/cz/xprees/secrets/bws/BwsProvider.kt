package cz.xprees.secrets.bws

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.SecretsIcons
import cz.xprees.secrets.bitwarden.BitwardenApi
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.ci
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.int
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.str
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenUrls
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.Jwt
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretFolder
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.AuthMethod
import cz.xprees.secrets.core.provider.AuthOption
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
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.varlock.VarlockItemSearch
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import javax.swing.Icon

/**
 * Bitwarden Secrets Manager (unofficial integration, not affiliated with Bitwarden): the secrets of an organization that a
 * machine account may read, through its access token. Each project is an EnvBridge project with one environment, a project's
 * secrets are its keys (see [BwsGrammar]). Values are decrypted in the IDE with the organization's key, which the identity
 * server sends encrypted with the access token's own key, as the Bitwarden SDK does it.
 */
class BwsProvider : SecretProvider {
    override val id: String = ID
    override val displayName: String = "Bitwarden Secrets Manager"
    override val icon: Icon get() = SecretsIcons.BITWARDEN

    // Secrets Manager has no environments: a project's one environment is not something users switch between
    override val switchesEnvironments: Boolean get() = false
    // ... so none can be created, renamed or deleted either: the environment actions stay off (SecretProvider defaults)

    override val referenceScheme: String = BwsGrammar.SCHEME
    override val referenceGrammar: ReferenceGrammar get() = BwsGrammar
    override val supportsWrites: Boolean get() = true

    // Projects are named by ID, else by name, exactly and then ignoring case when that names one
    override val namesIgnoreCase: Boolean get() = true

    override val instancePresets: List<Pair<String, String>> = listOf(
        "Bitwarden cloud (US)" to BitwardenUrls.US,
        "Bitwarden cloud (EU)" to BitwardenUrls.EU,
    )

    override val authMethods: List<AuthMethod> get() = BwsAuthMethods.ALL

    override fun defaultEnvironment(connection: SecretConnection): String = ENVIRONMENT

    override fun createClient(connection: SecretConnection): SecretsClient = BwsClient(connection)

    /** A project is a flat list: only the bound project's secrets (one request lists every project's anyway). */
    override fun keysIndexScope(bound: SecretScope, environments: List<ProviderEnvironment>): KeysIndexScope =
        KeysIndexScope(environments = listOf(bound.environment), folders = null)

    /** The web app's page of the organization's project (no I/O: the organization comes from the last sign-in). */
    override fun dashboardUrl(connection: SecretConnection, scope: SecretScope?, organizationId: String?, key: String?): String {
        val base = BitwardenUrls.of(connection.baseUrl).webVault
        val organization = organizationId ?: BwsClient.storedOrganization(connection.id) ?: return "$base/#/sm"
        val project = scope?.projectId?.takeIf { it != NO_PROJECT && BwsMemory.get(connection.id)?.state?.projects?.any { p -> p.id == it } == true }
        return "$base/#/sm/${enc(organization)}" + (project?.let { "/projects/${enc(it)}/secrets" } ?: "/secrets")
    }

    override fun forget(connectionId: String?) = BwsMemory.forget(connectionId)

    override fun listingNote(connection: SecretConnection): String? {
        val state = BwsMemory.get(connection.id)?.state ?: return null
        val notes = state.problems + state.duplicates.map { (project, key) -> "\"$key\" appears more than once in ${state.projectName(project)}: the oldest is read" }
        if (notes.isEmpty()) return null
        return notes.take(3).joinToString("; ") + if (notes.size > 3) "; and ${notes.size - 3} more" else ""
    }

    private fun enc(text: String) = URLEncoder.encode(text, StandardCharsets.UTF_8)

    companion object {
        const val ID = "bitwarden-sm"

        /** A project's only environment. */
        const val ENVIRONMENT = "default"

        /** The project of secrets that belong to none (a machine account may be given such a secret directly). */
        const val NO_PROJECT = "-"
    }
}

object BwsAuthMethods {
    const val ACCESS_TOKEN = "access-token"
    const val OPTION_ACCESS_TOKEN = "accessToken"
    const val OPTION_IDENTITY_URL = "identityUrl"
    const val OPTION_API_URL = "apiUrl"

    val ALL: List<AuthMethod> = listOf(
        AuthMethod(
            id = ACCESS_TOKEN,
            displayName = SecretsBundle.message("auth.bws.token.name"),
            description = SecretsBundle.message("auth.bws.token.description"),
            options = listOf(
                AuthOption(OPTION_IDENTITY_URL, SecretsBundle.message("auth.bws.option.identityUrl.label"), required = false, hint = SecretsBundle.message("auth.bws.option.identityUrl.hint"), validate = ::validateUrl),
                AuthOption(OPTION_API_URL, SecretsBundle.message("auth.bws.option.apiUrl.label"), required = false, hint = SecretsBundle.message("auth.bws.option.apiUrl.hint"), validate = ::validateUrl),
            ),
            secretOptions = listOf(
                AuthOption(OPTION_ACCESS_TOKEN, SecretsBundle.message("auth.bws.option.accessToken.label"), validate = BwsAccessToken::problem),
            ),
            setupLinks = listOf(SetupLink(SecretsBundle.message("auth.link.bws.machine")) { _ -> "https://bitwarden.com/help/access-tokens/" }),
        ),
    )

    /** The same rule as the server address: `https://`, plain `http://` only for a loopback address (the token travels along). */
    private fun validateUrl(value: String): String? =
        if (value.isBlank() || SecretConnection.normalizeBaseUrl(value) != null) null else SecretsBundle.message("auth.bws.option.url.invalid")

    /**
     * The identity and API addresses of [connection]: its identity / API URL options when set, else those of its base URL
     * (the US and EU clouds have their own hosts; a self-hosted server serves `<base>/identity` and `<base>/api`).
     *
     * An option saved before the URL rule existed (`http://` to another host) is kept as it is here, so it still identifies the
     * connection, and is refused when used: [BitwardenApi.send] sends nothing to such an address.
     */
    fun urls(connection: SecretConnection): BitwardenUrls {
        val base = BitwardenUrls.of(connection.baseUrl)
        fun option(key: String) = connection.option(key)?.trim()?.takeIf { it.isNotEmpty() }?.let { SecretConnection.normalizeBaseUrl(it) ?: it.trimEnd('/') }
        return BitwardenUrls(
            base.webVault,
            option(OPTION_IDENTITY_URL) ?: base.identity,
            option(OPTION_API_URL) ?: base.api,
        )
    }
}

/** A project, its name decrypted. */
data class BwsProject(val id: String, val name: String)

/** A secret, decrypted; never log it ([toString] leaves the values out). */
class BwsSecret(val id: String, val key: String, val value: String, val note: String, val projectId: String?, val creationDate: String) {
    override fun toString(): String = "BwsSecret(id=$id, project=$projectId)"
}

/** What one sync read: the organization's projects and the secrets the machine account may read, decrypted. */
class BwsState(val organizationId: String, val projects: List<BwsProject>, val secrets: List<BwsSecret>, val problems: List<String>) {
    /** The secrets of each project (by ID; [BwsProvider.NO_PROJECT] for none), oldest first. */
    val byProject: Map<String, List<BwsSecret>> = secrets.sortedBy { it.creationDate }.groupBy { it.projectId ?: BwsProvider.NO_PROJECT }

    /** (project, key) pairs held by more than one secret. */
    val duplicates: List<Pair<String, String>> =
        byProject.flatMap { (project, list) -> list.groupingBy { it.key }.eachCount().filterValues { it > 1 }.keys.map { project to it } }

    fun projectName(id: String): String = if (id == BwsProvider.NO_PROJECT) "secrets without a project" else "project \"${projects.firstOrNull { it.id == id }?.name ?: id}\""

    override fun toString(): String = "BwsState(projects=${projects.size}, secrets=${secrets.size})"
}

/** The last sync of each connection, shared by every client of it (one sync per launch). Values included: never log it. */
object BwsMemory {
    class Entry(val state: BwsState, val syncedAt: Instant, val checkedAt: Long)

    private val entries = ConcurrentHashMap<String, Entry>()

    fun get(connectionId: String): Entry? = entries[connectionId]

    fun put(connectionId: String, entry: Entry) {
        entries[connectionId] = entry
    }

    fun forget(connectionId: String?) {
        if (connectionId == null) entries.clear() else entries.remove(connectionId)
    }
}

/**
 * [SecretsClient] for one Secrets Manager connection.
 *
 * - **Sign-in**: the access token (stored in the IDE's password storage as the connection's secret option) signs in with OAuth
 *   client credentials (`POST <identity>/connect/token`, `scope=api.secrets`). The response's `encrypted_payload` (a type 2
 *   EncString) is decrypted with the access token's key and holds the organization's key; the organization's ID is the JWT's
 *   `organization` claim. Access token (JWT), organization ID and key are kept in the password storage as the session; when the
 *   JWT expires the access token signs in again (there is no refresh token). Sign Out forgets the session and the access token.
 * - **Reads**: `GET /organizations/{org}/projects` and `GET /organizations/{org}/secrets/sync` (every secret the machine account
 *   may read, with values), decrypted after checking each MAC; later fresh reads pass `lastSyncedDate`, and an unchanged
 *   organization isn't read again ([BwsMemory]).
 * - **Writes**: `POST /organizations/{org}/secrets`, `PUT /secrets/{id}`, `POST /secrets/delete`; key, value and note are
 *   always encrypted as type 2 with the organization's key. Moving a secret to another project changes its project
 *   (`projectIds`), so it keeps its ID.
 */
class BwsClient(private val connection: SecretConnection) : SecretsClient, VarlockItemSearch {
    private val api = BitwardenApi(BwsAuthMethods.urls(connection), BitwardenApi.deviceId(connection.id))

    private class Session(val tokens: TokenSet, val organizationId: String, val key: SymmetricKey)

    // ---- Sign-in -------------------------------------------------------------------------------------------------------

    override fun signIn(interaction: SignInInteraction): String {
        BwsMemory.forget(connection.id)
        return login().tokens.account.orEmpty()
    }

    override fun signOut() {
        CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
        CredentialVault.remove(connection.id, CredentialVault.secretOptionSlot(BwsAuthMethods.OPTION_ACCESS_TOKEN))
        sessions.remove(connection.id)
        BwsMemory.forget(connection.id)
    }

    override fun hasCredentials(): Boolean = accessToken() != null

    private fun accessToken(): String? = CredentialVault.get(connection.id, CredentialVault.secretOptionSlot(BwsAuthMethods.OPTION_ACCESS_TOKEN))?.trim()?.ifEmpty { null }

    /** Signs in with the stored access token and stores the session. */
    private fun login(): Session = synchronized(locks.computeIfAbsent(connection.id) { Any() }) {
        val text = accessToken() ?: throw SecretProviderException(
            Kind.AUTH_REQUIRED,
            "Connection '${connection.name}' has no access token; add the machine account's access token in Settings › Tools › EnvBridge",
        )
        val token = BwsAccessToken.parse(text)
        try {
            val response = api.send(
                "POST", "${api.urls.identity}/connect/token",
                form = mapOf("scope" to "api.secrets", "client_id" to token.id, "client_secret" to token.clientSecret, "grant_type" to "client_credentials"),
            )
            if (!response.isSuccess) {
                if (response.status == 400 || response.status == 401) {
                    throw SecretProviderException(
                        Kind.AUTH_REQUIRED,
                        "Bitwarden refused the access token" + (BitwardenApi.message(response)?.let { ": $it" } ?: "; it may have been revoked or expired"),
                    )
                }
                throw BitwardenApi.failure(response, "Signing in to Bitwarden Secrets Manager")
            }
            val o = response.obj("Signing in")
            val jwt = o.str("access_token") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden sent no access token")
            val payload = o.str("encrypted_payload") ?: throw SecretProviderException(
                Kind.SERVER,
                "The server sent no encrypted organization key; is ${api.urls.identity} a Bitwarden server with Secrets Manager?",
            )
            val plain = BitwardenCrypto.decrypt(payload, token.key)
            val keyBytes = try {
                val json = JsonParser.parseString(String(plain, StandardCharsets.UTF_8)).asJsonObject
                BitwardenCrypto.unb64(json.str("encryptionKey") ?: throw IllegalStateException())
            } catch (e: Exception) {
                throw SecretProviderException(Kind.SERVER, "Bitwarden sent an unreadable organization key")
            } finally {
                BitwardenCrypto.wipe(plain)
            }
            val key = try {
                SymmetricKey.of(keyBytes)
            } finally {
                BitwardenCrypto.wipe(keyBytes)
            }
            val organization = Jwt.stringClaim(jwt, "organization")
                ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's token names no organization; is this a machine account's access token?")
            val expiresAt = o.int("expires_in")?.let { System.currentTimeMillis() / 1000 + it } ?: Jwt.expiresAt(jwt)
            val session = Session(
                TokenSet(
                    accessToken = jwt,
                    expiresAt = expiresAt,
                    account = "Machine account ${token.id.substringBefore('-')}… (organization ${organization.substringBefore('-')}…)",
                    extra = mapOf(EXTRA_ORGANIZATION to organization, EXTRA_KEY to BitwardenCrypto.b64(key.bytes())),
                ),
                organization,
                key,
            )
            CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, session.tokens.toJson())
            sessions[connection.id] = session
            session
        } finally {
            token.key.wipe()
        }
    }

    private fun load(): Session? {
        val tokens = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)?.let(TokenSet::fromJson) ?: return null
        val organization = tokens.extra[EXTRA_ORGANIZATION] ?: return null
        val key = tokens.extra[EXTRA_KEY]?.let { runCatching { SymmetricKey.of(BitwardenCrypto.unb64(it)) }.getOrNull() } ?: return null
        return Session(tokens, organization, key)
    }

    /** The session with a valid token: signs in again with the access token when it expired or is missing. */
    private fun session(forceRenew: Boolean = false): Session {
        val current = sessions[connection.id] ?: load()
        if (current != null && !forceRenew && !current.tokens.isExpired()) return current.also { sessions[connection.id] = it }
        return login()
    }

    /** An API call with the session's token; a 401 signs in again once and retries. */
    private fun <T> authorized(call: (Session) -> T): T {
        val session = session()
        return try {
            call(session)
        } catch (e: SecretProviderException) {
            if (e.kind != Kind.AUTH_REQUIRED) throw e
            call(session(forceRenew = true))
        }
    }

    // ---- Reading -------------------------------------------------------------------------------------------------------

    /** The organization's projects and readable secrets, synced once and shared ([BwsMemory]). */
    private fun state(fresh: Boolean): BwsState {
        fun usable(entry: BwsMemory.Entry?): Boolean {
            entry ?: return false
            val age = System.currentTimeMillis() - entry.checkedAt
            return age < REUSE_MS || !fresh && age < BROWSE_MS
        }
        BwsMemory.get(connection.id)?.takeIf(::usable)?.let { return it.state }
        synchronized(locks.computeIfAbsent(connection.id) { Any() }) {
            val entry = BwsMemory.get(connection.id)
            if (usable(entry)) return entry!!.state
            return authorized { session ->
                val started = Instant.now()
                val org = enc(session.organizationId)
                val since = entry?.takeIf { it.state.organizationId == session.organizationId }?.syncedAt
                val sync = api.get("/organizations/$org/secrets/sync" + (since?.let { "?lastSyncedDate=" + enc(it.toString()) }.orEmpty()), session.tokens.accessToken, "Reading the secrets")
                    .obj("Reading the secrets")
                if (entry != null && since != null && sync.ci("hasChanges")?.asBoolean == false) {
                    BwsMemory.put(connection.id, BwsMemory.Entry(entry.state, started, System.currentTimeMillis()))
                    return@authorized entry.state
                }
                val problems = mutableListOf<String>()
                val projects = api.get("/organizations/$org/projects", session.tokens.accessToken, "Listing the projects").obj("Listing the projects")
                    .array("data").mapNotNull { element ->
                        val p = element.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
                        val id = p.str("id") ?: return@mapNotNull null
                        val name = try {
                            BitwardenCrypto.decryptString(p.str("name").orEmpty(), session.key)
                        } catch (e: SecretProviderException) {
                            problems += "project $id can't be decrypted (${e.message})"
                            id
                        }
                        BwsProject(id, name)
                    }
                val secrets = (sync.ci("secrets")?.takeIf { it.isJsonObject }?.asJsonObject?.array("data") ?: JsonArray()).mapNotNull { element ->
                    val s = element.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
                    val id = s.str("id") ?: return@mapNotNull null
                    try {
                        BwsSecret(
                            id = id,
                            key = BitwardenCrypto.decryptString(s.str("key").orEmpty(), session.key),
                            value = BitwardenCrypto.decryptString(s.str("value").orEmpty(), session.key),
                            note = s.str("note")?.takeIf { it.isNotEmpty() }?.let { BitwardenCrypto.decryptString(it, session.key) }.orEmpty(),
                            projectId = s.array("projects").firstNotNullOfOrNull { p -> p.takeIf { it.isJsonObject }?.asJsonObject?.str("id") },
                            creationDate = s.str("creationDate").orEmpty(),
                        )
                    } catch (e: SecretProviderException) {
                        problems += "secret $id can't be decrypted (${e.message})"
                        null
                    }
                }
                val state = BwsState(session.organizationId, projects, secrets, problems)
                BwsMemory.put(connection.id, BwsMemory.Entry(state, started, System.currentTimeMillis()))
                state
            }
        }
    }

    /** The project ID [projectId] names (an ID, else a name: exactly, then ignoring case when that names one). */
    private fun projectOf(state: BwsState, projectId: String): String {
        if (projectId == BwsProvider.NO_PROJECT) return projectId
        state.projects.firstOrNull { it.id.equals(projectId, ignoreCase = true) }?.let { return it.id }
        val exact = state.projects.filter { it.name == projectId }
        val matches = exact.ifEmpty { state.projects.filter { it.name.equals(projectId, ignoreCase = true) } }
        if (matches.size > 1) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "\"$projectId\" matches several Secrets Manager projects: ${matches.joinToString { "\"${it.name}\" (ID ${it.id})" }}; name the one you mean by its ID",
            )
        }
        return matches.singleOrNull()?.id ?: throw SecretProviderException(
            Kind.NOT_FOUND,
            "No Secrets Manager project \"$projectId\" that this machine account may read; give it access to the project, or refresh",
        )
    }

    override fun listProjects(): List<ProviderProject> {
        val state = state(fresh = false)
        val environments = listOf(ProviderEnvironment(slug = BwsProvider.ENVIRONMENT, name = BwsProvider.ENVIRONMENT))
        val projects = state.projects.sortedBy { it.name.lowercase() }
            .map { ProviderProject(id = it.id, name = it.name, slug = it.id, environments = environments, organizationId = state.organizationId) }
        val loose = if (state.byProject.containsKey(BwsProvider.NO_PROJECT)) {
            listOf(ProviderProject(BwsProvider.NO_PROJECT, "(no project)", BwsProvider.NO_PROJECT, environments, state.organizationId))
        } else {
            emptyList()
        }
        return projects + loose
    }

    // A project has no folders
    override fun listFolders(scope: SecretScope): List<SecretFolder> = emptyList()

    override fun listSecrets(scope: SecretScope): List<SecretEntry> = listSecrets(scope, fresh = true)

    override fun listSecrets(scope: SecretScope, fresh: Boolean): List<SecretEntry> {
        if (SecretScope.normalizePath(scope.path) != "/") return emptyList()
        val state = state(fresh)
        val project = projectOf(state, scope.projectId)
        val seen = HashSet<String>()
        return state.byProject[project].orEmpty().filter { seen.add(it.key) }.map { secret ->
            SecretEntry(
                key = secret.key,
                value = SecretValue(secret.value),
                comment = secret.note,
                path = "/",
                environment = scope.environment,
                id = secret.id,
            )
        }
    }

    /** varlock's `bitwarden(id)`: the value of the secret with that ID, in any project the machine account may read. */
    override fun varlockItemField(query: String, field: String, fresh: Boolean): String? =
        state(fresh).secrets.firstOrNull { it.id.equals(query, ignoreCase = true) }?.value

    /** The project and key of the secret [query] names, as `bws://<project ID>/<key>`. */
    override fun varlockItemReference(query: String, field: String): SecretReference? {
        val secret = BwsMemory.get(connection.id)?.state?.secrets?.firstOrNull { it.id.equals(query, ignoreCase = true) } ?: return null
        return SecretReference(BwsGrammar.SCHEME, key = secret.key, projectId = secret.projectId ?: BwsProvider.NO_PROJECT)
    }

    // ---- Writes --------------------------------------------------------------------------------------------------------

    /** The one secret [key] names in the project of [scope]; several fail, naming their IDs. */
    private fun requireSecret(state: BwsState, scope: SecretScope, key: String): BwsSecret {
        val project = projectOf(state, scope.projectId)
        val matches = state.byProject[project].orEmpty().filter { it.key == key }
        if (matches.size > 1) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "\"$key\" is the key of several secrets in ${state.projectName(project)} (IDs ${matches.joinToString { it.id }}); rename all but one in Bitwarden first",
            )
        }
        return matches.singleOrNull() ?: throw SecretProviderException(Kind.NOT_FOUND, "No secret \"$key\" in ${state.projectName(project)}; refresh and try again")
    }

    private fun body(session: Session, key: String, value: String, note: String, projectId: String?): JsonObject = JsonObject().apply {
        addProperty("key", BitwardenCrypto.encryptString(key.trim(), session.key))
        addProperty("value", BitwardenCrypto.encryptString(value, session.key))
        addProperty("note", BitwardenCrypto.encryptString(note.trim(), session.key))
        add("projectIds", JsonArray().apply { projectId?.takeIf { it != BwsProvider.NO_PROJECT }?.let(::add) })
    }

    private fun <T> write(change: () -> T): T = try {
        change()
    } finally {
        BwsMemory.forget(connection.id)
    }

    private fun validKey(key: String) {
        if (key.isBlank() || key.length > MAX_KEY) throw SecretProviderException(Kind.CONFIGURATION, "A Secrets Manager key is 1 to $MAX_KEY characters and not only spaces")
    }

    private fun validValue(value: String) {
        if (value.isEmpty() || value.length > MAX_VALUE) throw SecretProviderException(Kind.CONFIGURATION, "A Secrets Manager value is 1 to $MAX_VALUE characters")
    }

    override fun createSecret(scope: SecretScope, key: String, value: SecretValue, comment: String): WriteOutcome {
        validKey(key)
        validValue(value.reveal())
        val state = state(fresh = true)
        val project = projectOf(state, scope.projectId)
        if (project == BwsProvider.NO_PROJECT) {
            throw SecretProviderException(Kind.CONFIGURATION, "A machine account creates secrets in a project; choose one")
        }
        if (state.byProject[project].orEmpty().any { it.key == key.trim() }) {
            throw SecretProviderException(Kind.CONFIGURATION, "${state.projectName(project).replaceFirstChar { it.uppercase() }} already has a secret \"$key\"; edit it instead")
        }
        write {
            authorized { session ->
                api.post("/organizations/${enc(session.organizationId)}/secrets", session.tokens.accessToken, body(session, key, value.reveal(), comment, project), "Creating the secret")
            }
        }
        return WriteOutcome.APPLIED
    }

    /** Changes the value, and the note when [comment] isn't null; a [newKey] renames the secret in the same request. */
    override fun updateSecret(scope: SecretScope, key: String, value: SecretValue, comment: String?, newKey: String?): WriteOutcome {
        val rename = renameTarget(key, newKey)
        validValue(value.reveal())
        val state = state(fresh = true)
        val secret = requireSecret(state, scope, key)
        if (rename != null) {
            validKey(rename)
            if (state.byProject[secret.projectId ?: BwsProvider.NO_PROJECT].orEmpty().any { it.key == rename.trim() }) {
                throw SecretProviderException(Kind.CONFIGURATION, "${state.projectName(secret.projectId ?: BwsProvider.NO_PROJECT).replaceFirstChar { it.uppercase() }} already has a secret \"$rename\"; choose another name")
            }
        }
        write {
            authorized { session ->
                val body = body(session, rename ?: secret.key, value.reveal(), comment ?: secret.note, secret.projectId).apply {
                    addProperty("valueChanged", value.reveal() != secret.value)
                }
                api.put("/secrets/${enc(secret.id)}", session.tokens.accessToken, body, "Changing the secret")
            }
        }
        return WriteOutcome.APPLIED
    }

    override fun deleteSecret(scope: SecretScope, key: String): WriteOutcome {
        val secret = requireSecret(state(fresh = true), scope, key)
        write { delete(listOf(secret.id)) }
        return WriteOutcome.APPLIED
    }

    /** `POST /secrets/delete`; the server answers per secret, an error for one fails with its message. */
    private fun delete(ids: List<String>) {
        authorized { session ->
            val response = api.send(
                "POST", "${api.urls.api}/secrets/delete", bearer = session.tokens.accessToken,
                json = JsonArray().apply { ids.forEach(::add) }.toString(),
            )
            if (!response.isSuccess) throw BitwardenApi.failure(response, "Deleting the secret")
            val errors = runCatching { response.obj("Deleting").array("data") }.getOrDefault(JsonArray())
                .mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject?.str("error")?.takeIf { e -> e.isNotBlank() } }
            if (errors.isNotEmpty()) throw SecretProviderException(Kind.FORBIDDEN, "Deleting the secret failed: ${errors.joinToString("; ")}")
        }
    }

    /**
     * Moves secrets to another project by changing their project (one request each; the secret keeps its ID, value and note).
     * A key that already exists in the destination fails unless [overwrite]: the destination's secret is then deleted after
     * the move.
     */
    override fun moveSecrets(source: SecretScope, secrets: List<SecretEntry>, destination: SecretScope, overwrite: Boolean): MoveResult {
        val keys = secrets.map { it.key }.distinct()
        val state = state(fresh = true)
        val to = projectOf(state, destination.projectId)
        if (to == BwsProvider.NO_PROJECT) throw SecretProviderException(Kind.CONFIGURATION, "Secrets can be moved to a project only")
        if (projectOf(state, source.projectId) == to || keys.isEmpty()) return MoveResult(keys)
        val moving = keys.map { requireSecret(state, source, it) }
        val existing = state.byProject[to].orEmpty().filter { s -> moving.any { it.key == s.key } }
        if (existing.isNotEmpty() && !overwrite) {
            throw SecretProviderException(Kind.CONFIGURATION, "${state.projectName(to).replaceFirstChar { it.uppercase() }} already has ${existing.joinToString { "\"${it.key}\"" }}")
        }
        write {
            authorized { session ->
                for (secret in moving) {
                    val body = body(session, secret.key, secret.value, secret.note, to).apply { addProperty("valueChanged", false) }
                    api.put("/secrets/${enc(secret.id)}", session.tokens.accessToken, body, "Moving the secret")
                }
            }
            if (existing.isNotEmpty()) delete(existing.map { it.id })
        }
        return MoveResult(keys)
    }

    private fun enc(text: String) = URLEncoder.encode(text, StandardCharsets.UTF_8)

    private fun JsonObject.array(name: String): JsonArray = ci(name)?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()

    companion object {
        const val EXTRA_ORGANIZATION = "organizationId"
        const val EXTRA_KEY = "organizationKey"

        /** Reuse the last sync for this long (a launch reading many references), then check for changes. */
        const val REUSE_MS = 10_000L

        /** Browsing and the keys index take the last sync as it is for this long. */
        const val BROWSE_MS = 10 * 60_000L

        // The SDK's limits (SecretCreateRequest)
        const val MAX_KEY = 500
        const val MAX_VALUE = 25_000

        private val sessions = ConcurrentHashMap<String, Session>()
        private val locks = ConcurrentHashMap<String, Any>()

        /** The organization of [connectionId]'s stored session, without I/O. */
        fun storedOrganization(connectionId: String): String? =
            CredentialVault.get(connectionId, CredentialVault.SLOT_SESSION)?.let(TokenSet::fromJson)?.extra?.get(EXTRA_ORGANIZATION)
    }
}
