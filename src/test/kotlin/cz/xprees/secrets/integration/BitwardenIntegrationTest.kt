package cz.xprees.secrets.integration

import com.google.gson.JsonArray
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenClient
import cz.xprees.secrets.bitwarden.BitwardenKdfUpgrade
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.BwBuiltin
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.util.UUID

/**
 * The Bitwarden provider's native client against a real Vaultwarden (`scripts/integration/start.sh`, pinned image). The test
 * registers its own accounts through Vaultwarden's API, generating the user key, the RSA key pair and the protected private
 * key itself, creates an organization with collections (one nested), folders (one nested) and items with and without their
 * own item keys, then signs in as a user would: email and master password (and two-step login with an authenticator app, for
 * a second account), the personal API key. Reads, launches and writes go through the plugin's services.
 *
 * Not covered here: single sign-on (needs an identity provider), the email two-step code (needs SMTP) and the official cloud
 * (needs an account); the platform tests cover those flows against a mock.
 */
class BitwardenIntegrationTest : BasePlatformTestCase() {
    private val baseUrl get() = IntegrationEnv.require("ENVBRIDGE_IT_VAULTWARDEN_URL")
    private val connections = mutableListOf<SecretConnection>()
    private val notices = mutableListOf<Int>()
    private val defaultNotifier = BitwardenKdfUpgrade.notifier

    override fun setUp() {
        super.setUp()
        BitwardenKdfUpgrade.notifier = { _, _, kdf -> notices += kdf.iterations }
        BitwardenKdfUpgrade.forget(null)
    }

    override fun tearDown() {
        try {
            BitwardenKdfUpgrade.notifier = defaultNotifier
            BitwardenKdfUpgrade.forget(null)
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null; restrictToBoundProject = true }
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
        } finally {
            super.tearDown()
        }
    }

    // ---- Accounts and vault content, made through Vaultwarden's API ----

    /** An account registered by the test, with the keys it generated (as Bitwarden's clients do at sign-up). */
    class Account(val email: String, val password: String, val userKey: SymmetricKey, val rsa: KeyPair, val iterations: Int = KDF_ITERATIONS) {
        lateinit var userId: String
        lateinit var token: String
    }

    private class Api(val baseUrl: String) {
        private val http = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build()

        fun call(method: String, path: String, body: String? = null, token: String? = null, form: Boolean = false, accept: String = "application/json"): HttpResponse<String> {
            val request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .header("Accept", accept)
                .header("Device-Type", "25")
                .header("Bitwarden-Client-Name", "cli")
                .header("Bitwarden-Client-Version", "2026.11.1")
                .apply {
                    token?.let { header("Authorization", "Bearer $it") }
                    if (body != null) header("Content-Type", if (form) "application/x-www-form-urlencoded" else "application/json")
                }
                .method(method, body?.let { HttpRequest.BodyPublishers.ofString(it) } ?: HttpRequest.BodyPublishers.noBody())
                .build()
            // Vaultwarden's rate limiter (refilled every second by start.sh's settings) can still refuse a burst of sign-ups
            repeat(5) {
                val response = http.send(request, HttpResponse.BodyHandlers.ofString())
                if (response.statusCode() != 429) return response
                Thread.sleep(1_500)
            }
            return http.send(request, HttpResponse.BodyHandlers.ofString())
        }

        fun json(method: String, path: String, body: JsonObject? = null, token: String? = null): JsonObject {
            val response = call(method, path, body?.toString(), token)
            check(response.statusCode() in 200..299) { "$method $path: HTTP ${response.statusCode()} ${response.body().take(300)}" }
            return response.body().takeIf { it.isNotBlank() }?.let { JsonParser.parseString(it).asJsonObject } ?: JsonObject()
        }
    }

    private val api by lazy { Api(baseUrl) }

    /** Registers an account; one with fewer [iterations] than the server accepts is lowered to them afterwards, as an old account. */
    private fun register(iterations: Int = KDF_ITERATIONS): Account {
        val account = Account("it-${UUID.randomUUID().toString().take(8)}@example.com", "it-master-${UUID.randomUUID()}", SymmetricKey.generate(),
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair(), iterations)
        val tokenResponse = api.call("POST", "/identity/accounts/register/send-verification-email", """{"email":"${account.email}","name":"EnvBridge IT"}""")
        check(tokenResponse.statusCode() == 200) { "registration refused: ${tokenResponse.body()}" }
        val verification = JsonParser.parseString(tokenResponse.body()).asString
        val kdf = BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, iterations)
        val masterKey = BitwardenCrypto.masterKey(account.password.toCharArray(), account.email, kdf)
        api.json(
            "POST", "/identity/accounts/register/finish",
            JsonObject().apply {
                addProperty("email", account.email)
                addProperty("emailVerificationToken", verification)
                addProperty("kdf", 0)
                addProperty("kdfIterations", maxOf(iterations, VaultwardenDatabase.MINIMUM_ITERATIONS))
                addProperty("masterPasswordHash", BitwardenCrypto.masterPasswordHash(masterKey, account.password.toCharArray()))
                addProperty("key", BitwardenCrypto.encrypt(account.userKey.bytes(), BitwardenCrypto.stretch(masterKey)))
                add("keys", JsonObject().apply {
                    addProperty("encryptedPrivateKey", BitwardenCrypto.encrypt(account.rsa.private.encoded, account.userKey))
                    addProperty("publicKey", BitwardenCrypto.b64(account.rsa.public.encoded))
                })
            },
        )
        if (iterations < VaultwardenDatabase.MINIMUM_ITERATIONS) VaultwardenDatabase.setKdfIterations(VaultwardenDatabase.HTTP, account.email, iterations)
        return account
    }

    private fun hash(account: Account): String {
        val masterKey = BitwardenCrypto.masterKey(account.password.toCharArray(), account.email, BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, account.iterations))
        return BitwardenCrypto.masterPasswordHash(masterKey, account.password.toCharArray())
    }

    /** What a populated vault holds: the IDs the tests read and write. */
    class Fixture(val account: Account, val orgKey: SymmetricKey, val orgId: String, val work: String, val engineering: String, val backend: String) {
        val items = LinkedHashMap<String, String>()
    }

    private fun cipher(name: String, key: SymmetricKey, ownKey: SymmetricKey?, folderId: String?, orgId: String?, account: Account, password: String?, fields: Map<String, String> = emptyMap(), totp: String? = null, uri: String? = null, notes: String? = null) =
        JsonObject().apply {
            val k = ownKey ?: key
            fun e(v: String?) = v?.let { BitwardenCrypto.encryptString(it, k) }
            addProperty("type", 1)
            addProperty("name", e(name))
            addProperty("notes", e(notes))
            addProperty("folderId", folderId)
            addProperty("organizationId", orgId)
            addProperty("key", ownKey?.let { BitwardenCrypto.encrypt(it.bytes(), key) })
            addProperty("favorite", false)
            addProperty("reprompt", 0)
            add("login", JsonObject().apply {
                addProperty("username", e("svc-$name"))
                addProperty("password", e(password))
                addProperty("totp", e(totp))
                add("uris", JsonArray().apply {
                    uri?.let { u ->
                        add(JsonObject().apply {
                            addProperty("uri", e(u))
                            add("match", JsonNull.INSTANCE)
                            addProperty("uriChecksum", e(BitwardenCrypto.b64(BitwardenCrypto.sha256(u.toByteArray()))))
                        })
                    }
                })
            })
            add("fields", JsonArray().apply {
                fields.forEach { (n, v) ->
                    add(JsonObject().apply {
                        addProperty("name", e(n))
                        addProperty("value", e(v))
                        addProperty("type", 1)
                        add("linkedId", JsonNull.INSTANCE)
                    })
                }
            })
            addProperty("encryptedFor", account.userId)
        }

    /** Registers an account, signs in through the plugin, and fills the vault through the API. */
    private fun populated(iterations: Int = KDF_ITERATIONS): Pair<Fixture, SecretConnection> {
        val account = register(iterations)
        val connection = connection(account)
        SecretsService.getInstance().client(connection).signIn(Interaction(account))
        val session = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!
        account.token = session.accessToken
        account.userId = session.extra.getValue("userId")
        val t = account.token

        fun folder(name: String) = api.json("POST", "/api/folders", JsonObject().apply { addProperty("name", BitwardenCrypto.encryptString(name, account.userKey)) }, t).get("id").asString
        val work = folder("Work")
        val prod = folder("Work/Prod")

        // An organization: its key shared with the owner under their public key, its own key pair, a default collection
        val orgKey = SymmetricKey.generate()
        val orgRsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val org = api.json(
            "POST", "/api/organizations",
            JsonObject().apply {
                addProperty("name", "Acme IT")
                addProperty("billingEmail", account.email)
                addProperty("collectionName", BitwardenCrypto.encryptString("Engineering", orgKey))
                addProperty("key", BitwardenCrypto.rsaEncrypt(orgKey.bytes(), account.rsa.public.encoded))
                add("keys", JsonObject().apply {
                    addProperty("encryptedPrivateKey", BitwardenCrypto.encrypt(orgRsa.private.encoded, orgKey))
                    addProperty("publicKey", BitwardenCrypto.b64(orgRsa.public.encoded))
                })
                addProperty("planType", 0)
            },
            t,
        ).get("id").asString
        val engineering = api.json("GET", "/api/organizations/$org/collections", token = t).getAsJsonArray("data").first().asJsonObject.get("id").asString
        val backend = api.json(
            "POST", "/api/organizations/$org/collections",
            JsonObject().apply {
                addProperty("name", BitwardenCrypto.encryptString("Engineering/Backend", orgKey))
                add("groups", JsonArray())
                add("users", JsonArray())
            },
            t,
        ).get("id").asString

        val fixture = Fixture(account, orgKey, org, work, engineering, backend)
        fun personal(name: String, folderId: String?, ownKey: Boolean, password: String, fields: Map<String, String> = emptyMap(), totp: String? = null, uri: String? = null, notes: String? = null) {
            fixture.items[name] = api.json("POST", "/api/ciphers", cipher(name, account.userKey, if (ownKey) SymmetricKey.generate() else null, folderId, null, account, password, fields, totp, uri, notes), t).get("id").asString
        }
        fun shared(name: String, collection: String, ownKey: Boolean, password: String, fields: Map<String, String> = emptyMap()) {
            val body = JsonObject().apply {
                add("cipher", cipher(name, orgKey, if (ownKey) SymmetricKey.generate() else null, null, org, account, password, fields))
                add("collectionIds", JsonArray().apply { add(collection) })
            }
            fixture.items[name] = api.json("POST", "/api/ciphers/create", body, t).get("id").asString
        }
        personal("Database", work, ownKey = false, "db-pass", mapOf("API_KEY" to "k-123"), totp = TOTP_SEED, uri = "https://db.example.com", notes = "rotated monthly")
        personal("Keyed", prod, ownKey = true, "keyed-pass", mapOf("SECRET" to "item-key-secret"))
        personal("GitHub", null, ownKey = false, "gh-pass")
        personal("github", null, ownKey = true, "other-gh")
        shared("Shared DB", engineering, ownKey = false, "org-pass", mapOf("TOKEN" to "org-token"))
        shared("Deploy", backend, ownKey = true, "deploy-pass", mapOf("SSH" to "deploy-key"))
        SecretsService.getInstance().invalidate(connection.id)
        return fixture to connection
    }

    private fun connection(account: Account, method: String = BitwardenAuthMethods.PASSWORD, options: Map<String, String> = mapOf(BitwardenAuthMethods.OPTION_EMAIL to account.email)): SecretConnection {
        val connection = SecretConnection("it-bw-${System.nanoTime()}", BitwardenProvider.ID, "Vaultwarden ${connections.size}", baseUrl, method, options)
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private class Interaction(val account: Account, val code: (String) -> String? = { null }) : SignInInteraction {
        val handedOut = mutableListOf<CharArray>()
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override fun askPassword(title: String, prompt: String): CharArray = account.password.toCharArray().also { handedOut += it }
        override fun askText(title: String, prompt: String): String? = code(prompt)
        override fun confirm(title: String, message: String, confirmText: String): Boolean = true
    }

    private fun scope(path: String, recursive: Boolean = false) = SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, path, recursive)

    private fun values(connection: SecretConnection, path: String) =
        SecretsService.getInstance().client(connection).listSecrets(scope(path)).associate { it.key to it.value.reveal() }

    // ---- Tests ----

    fun `test reading personal and organization items, nested folders and collections, item keys`() {
        val (fixture, connection) = populated()
        val client = SecretsService.getInstance().client(connection)
        assertThat(client.listProjects().single().name).contains(fixture.account.email)
        assertThat(client.listFolders(scope("/")).map { it.path }).startsWith("/Engineering", "/Work").hasSize(4)
        assertThat(client.listFolders(scope("/Engineering")).map { it.path }).containsExactly("/Engineering/Backend", "/Engineering/Shared DB")
        assertThat(client.listFolders(scope("/Work")).map { it.path }).containsExactly("/Work/Prod", "/Work/Database")

        val db = values(connection, "/Work/Database")
        assertThat(db).containsEntry("username", "svc-Database").containsEntry("password", "db-pass").containsEntry("API_KEY", "k-123")
            .containsEntry("uri", "https://db.example.com").containsEntry("notes", "rotated monthly")
        assertThat(db["totp"]).isIn(BitwardenTotp.code(TOTP_SEED), BitwardenTotp.code(TOTP_SEED, System.currentTimeMillis() - 30_000))
        assertThat(values(connection, "/Work/Prod/Keyed")).containsEntry("SECRET", "item-key-secret")
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("TOKEN", "org-token")
        assertThat(values(connection, "/Engineering/Backend/Deploy")).containsEntry("SSH", "deploy-key").containsEntry("password", "deploy-pass")
        assertThat(values(connection, "/${fixture.items.getValue("github")}")).containsEntry("password", "other-gh")
        assertThatThrownBy { values(connection, "/GITHUB") }.hasMessageContaining("matches several items").hasMessageContaining(fixture.items.getValue("github"))

        val all = SecretsService.getInstance().client(connection).listSecrets(scope("/", recursive = true))
        assertThat(all.map { it.path }.distinct()).hasSize(6)
    }

    fun `test a launch resolves bw references from one sync`() {
        val (fixture, connection) = populated()
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id; projectId = BitwardenProvider.PROJECT; environment = BitwardenProvider.ENVIRONMENT; path = null
            useProjectFile = false; restrictToBoundProject = false
        }
        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "DB" to "bw://Work/Database/password",
                    "ORG" to "bw://Engineering/Backend/Deploy/SSH",
                    "BY_ID" to "bw://${fixture.items.getValue("Keyed")}/SECRET",
                ),
            ),
        )
        assertThat(result.environment).containsEntry("DB", "db-pass").containsEntry("ORG", "deploy-key").containsEntry("BY_ID", "item-key-secret")
    }

    fun `test writes round-trip through Vaultwarden`() {
        val (fixture, connection) = populated()
        val service = SecretsService.getInstance()
        service.createSecret(connection, scope("/Work/Database"), "NEW_KEY", SecretValue("new-value"))
        service.updateSecret(connection, scope("/Work/Database"), "password", SecretValue("db-pass-2"))
        service.updateSecret(connection, scope("/Work/Database"), "API_KEY", SecretValue("k-2"), newKey = "API_TOKEN")
        service.updateSecret(connection, scope("/Work/Prod/Keyed"), "SECRET", SecretValue("rotated"))
        service.createSecret(connection, scope("/Engineering/Backend/Deploy"), "EXTRA", SecretValue("org-extra"))
        service.createSecret(connection, scope("/Work"), "STRIPE", SecretValue("sk_test"), "billing")
        service.createSecret(connection, scope("/Engineering"), "ORG_NEW", SecretValue("org-new"))
        assertThat(service.deleteSecrets(connection, scope("/GitHub"), listOf("username")).values.single().isSuccess).isTrue()

        // A fresh client and sync: what the server stored
        BitwardenNative.forgetMemory(null)
        service.invalidate()
        assertThat(values(connection, "/Work/Database")).containsEntry("NEW_KEY", "new-value").containsEntry("password", "db-pass-2")
            .containsEntry("API_TOKEN", "k-2").doesNotContainKey("API_KEY").containsEntry("uri", "https://db.example.com").containsEntry("notes", "rotated monthly")
        assertThat(values(connection, "/Work/Prod/Keyed")).containsEntry("SECRET", "rotated")
        assertThat(values(connection, "/Engineering/Backend/Deploy")).containsEntry("EXTRA", "org-extra").containsEntry("SSH", "deploy-key")
        assertThat(values(connection, "/Work/STRIPE")).containsEntry("password", "sk_test").containsEntry("notes", "billing")
        assertThat(values(connection, "/Engineering/ORG_NEW")).containsEntry("password", "org-new")
        assertThat(values(connection, "/GitHub")).doesNotContainKey("username").containsEntry("password", "gh-pass")

        // Stored as Vaultwarden returns it: type 2 values, the password history, the organization item still in its collection
        val stored = api.json("GET", "/api/ciphers/${fixture.items.getValue("Database")}", token = fixture.account.token)
        assertThat(stored.getAsJsonObject("login").get("password").asString).startsWith("2.")
        // The replaced password, then (as the Bitwarden apps do) the renamed hidden field as "name: value", newest first
        assertThat(stored.getAsJsonArray("passwordHistory").map { BitwardenCrypto.decryptString(it.asJsonObject.get("password").asString, fixture.account.userKey) })
            .containsExactly("API_KEY: k-123", "db-pass")
        val deploy = api.json("GET", "/api/ciphers/${fixture.items.getValue("Deploy")}", token = fixture.account.token)
        assertThat(deploy.get("organizationId").asString).isEqualTo(fixture.orgId)
        assertThat(deploy.getAsJsonArray("collectionIds").map { it.asString }).containsExactly(fixture.backend)

        // Moves between items
        val entries = service.secrets(connection, scope("/Work/Database"), fresh = true).filter { it.key == "NEW_KEY" }
        assertThat(service.moveSecrets(connection, scope("/Work/Database"), entries, scope("/Engineering/Shared DB"), overwrite = false).moved).containsExactly("NEW_KEY")
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("NEW_KEY", "new-value")
        assertThat(values(connection, "/Work/Database")).doesNotContainKey("NEW_KEY")
    }

    fun `test a stale copy is refused by the server`() {
        val (fixture, connection) = populated()
        val native = BitwardenNative(connection)
        val stale = native.edit(fixture.items.getValue("GitHub"))
        // Vaultwarden lets a copy up to a second older than its revision through
        Thread.sleep(2_100)
        SecretsService.getInstance().updateSecret(connection, scope("/GitHub"), "password", SecretValue("changed-first"))
        stale.setBuiltin(BwBuiltin.PASSWORD, "lost-update")
        assertThatThrownBy { native.save(stale) }.hasMessageContaining("changed in Bitwarden since it was read")
        assertThat(values(connection, "/GitHub")).containsEntry("password", "changed-first")
    }

    fun `test an expired access token is renewed with the refresh token`() {
        val (_, connection) = populated()
        val session = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, session.copy(expiresAt = 0).toJson())
        assertThat(values(connection, "/GitHub")).containsEntry("password", "gh-pass")
        // Renewed and stored (Vaultwarden may hand out the same token again within the same second)
        assertThat(TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!.expiresAt).isGreaterThan(System.currentTimeMillis() / 1000)
        // A revoked or garbled token: AUTH_REQUIRED after the renewal fails too
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, session.copy(accessToken = "x.y.z", refreshToken = "garbage", expiresAt = 0).toJson())
        SecretsService.getInstance().invalidate(connection.id)
        assertThatThrownBy { values(connection, "/GitHub") }.matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }
    }

    fun `test the personal API key and the master password`() {
        val (fixture, _) = populated()
        val apiKey = api.json("POST", "/api/accounts/api-key", JsonObject().apply { addProperty("masterPasswordHash", hash(fixture.account)) }, fixture.account.token)
            .get("apiKey").asString
        val connection = connection(fixture.account, BitwardenAuthMethods.API_KEY, emptyMap())
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), "user.${fixture.account.userId}")
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), apiKey)
        val interaction = Interaction(fixture.account)
        assertThat(SecretsService.getInstance().client(connection).signIn(interaction)).isEqualTo(fixture.account.email)
        assertThat(interaction.handedOut.single().all { it == '\u0000' }).isTrue()
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("TOKEN", "org-token")
    }

    fun `test two-step login with an authenticator app`() {
        val account = register()
        val connection = connection(account)
        SecretsService.getInstance().client(connection).signIn(Interaction(account))
        val token = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!.accessToken
        // Turn on the authenticator: Vaultwarden checks a current code for the new secret
        val setup = api.json("POST", "/api/two-factor/get-authenticator", JsonObject().apply { addProperty("masterPasswordHash", hash(account)) }, token)
        val secret = setup.getAsJsonObject("authenticator").get("key").asString
        api.json(
            "POST", "/api/two-factor/authenticator",
            JsonObject().apply {
                addProperty("key", secret)
                addProperty("token", BitwardenTotp.code(secret))
                addProperty("userVerificationToken", setup.get("userVerificationToken").asString)
            },
            token,
        )
        // A code may be used once: sign in with the next period's (Vaultwarden accepts one period of drift)
        val prompts = mutableListOf<String>()
        val again = connection(account)
        SecretsService.getInstance().client(again).signIn(Interaction(account) { prompt -> prompts += prompt; BitwardenTotp.code(secret, System.currentTimeMillis() + 30_000) })
        assertThat(prompts.single()).contains("authenticator")
        assertThat(CredentialVault.get(again.id, CredentialVault.SLOT_SESSION)).isNotNull()
        // Without a code (no one to ask): a clear failure
        assertThatThrownBy { SecretsService.getInstance().client(connection(account)).signIn(Interaction(account)) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }.hasMessageContaining("two-step login code")
    }

    fun `test the offered KDF upgrade raises 100,000 rounds to 600,000 and keeps the vault readable`() {
        val (fixture, connection) = populated(WEAK_KDF_ITERATIONS)
        // The native sign-in left the account as it was and pointed it out
        assertThat(notices).containsExactly(WEAK_KDF_ITERATIONS)
        fun iterations() = api.json("POST", "/identity/accounts/prelogin", JsonObject().apply { addProperty("email", fixture.account.email) }).get("kdfIterations").asInt
        assertThat(iterations()).isEqualTo(WEAK_KDF_ITERATIONS)

        val client = SecretsService.getInstance().client(connection) as BitwardenClient
        val interaction = Interaction(fixture.account)
        assertThat(client.upgradeKdf(interaction)).isEqualTo(fixture.account.email)
        assertThat(iterations()).isEqualTo(600_000)
        assertThat(interaction.handedOut).hasSize(1).allMatch { a -> a.all { it == '\u0000' } }

        // The same vault through the new session: personal, item-key and organization items intact
        BitwardenNative.forgetMemory(null)
        SecretsService.getInstance().invalidate()
        assertThat(values(connection, "/Work/Database")).containsEntry("password", "db-pass").containsEntry("API_KEY", "k-123")
        assertThat(values(connection, "/Work/Prod/Keyed")).containsEntry("SECRET", "item-key-secret")
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("TOKEN", "org-token")
        // A new native sign-in derives the 600,000-round master key, which unwraps the user key the account was made with
        val fresh = connection(fixture.account)
        notices.clear()
        assertThat(SecretsService.getInstance().client(fresh).signIn(Interaction(fixture.account))).isEqualTo(fixture.account.email)
        assertThat(notices).isEmpty()
        assertThat(values(fresh, "/Work/Database")).containsEntry("password", "db-pass")
        val stored = TokenSet.fromJson(CredentialVault.get(fresh.id, CredentialVault.SLOT_SESSION)!!)!!
        assertThat(BitwardenCrypto.unb64(stored.extra.getValue(BitwardenNative.EXTRA_USER_KEY))).isEqualTo(fixture.account.userKey.bytes())
    }

    fun `test a wrong master password`() {
        val account = register()
        val wrong = Account(account.email, "not-the-password", account.userKey, account.rsa)
        assertThatThrownBy { SecretsService.getInstance().client(connection(account)).signIn(Interaction(wrong)) }
            .matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }.hasMessageNotContaining("not-the-password")
    }

    companion object {
        /** Bitwarden's default, and Vaultwarden's minimum for a new account. */
        private const val KDF_ITERATIONS = 600_000
        /** What older accounts may still have. */
        private const val WEAK_KDF_ITERATIONS = 100_000
        private const val TOTP_SEED = "JBSWY3DPEHPK3PXP"
    }
}
