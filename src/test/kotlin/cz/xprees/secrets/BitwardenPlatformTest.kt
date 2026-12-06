package cz.xprees.secrets

import com.google.gson.JsonParser
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenKdfUpgrade
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenGrammar
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.BitwardenVaultMemory
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy

class BitwardenPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBitwarden
    private val connections = mutableListOf<SecretConnection>()

    private lateinit var work: String
    private lateinit var prod: String
    private lateinit var engineering: String
    private lateinit var database: String
    private lateinit var github: String
    private lateinit var shared: String
    private lateinit var keyed: String
    private val defaultNotifier = BitwardenKdfUpgrade.notifier

    override fun setUp() {
        super.setUp()
        // The mock's account is at 5,000 rounds: the weak-KDF notice has its own tests (BitwardenKdfUpgradePlatformTest)
        BitwardenKdfUpgrade.notifier = { _, _, _ -> }
        mock = MockBitwarden()
        work = mock.addFolder("Work")
        prod = mock.addFolder("Work/Prod")
        engineering = mock.addCollection("Engineering")
        database = mock.addItem(
            "Database", folderId = work, username = "admin", password = "db-pass", totp = mock.totpSecret, uris = listOf("https://db.example.com"),
            notes = "rotated monthly", fields = listOf(MockBitwarden.Field("API_KEY", "k-123"), MockBitwarden.Field("region", "eu", 0), MockBitwarden.Field("linked", null, 3)),
        )
        github = mock.addItem("GitHub", password = "gh-pass")
        mock.addItem("github", password = "other-gh")
        shared = mock.addItem("Shared DB", collectionIds = listOf(engineering), password = "org-pass", fields = listOf(MockBitwarden.Field("TOKEN", "org-token")))
        keyed = mock.addItem("Keyed", folderId = prod, password = "keyed-pass", fields = listOf(MockBitwarden.Field("SECRET", "item-key-secret")), itemKey = true)
    }

    override fun tearDown() {
        try {
            val secretKeys = listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)
            connections.forEach { CredentialVault.removeAll(it.id, secretKeys) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            ProjectSecretsSettings.getInstance(project).update {
                connectionId = null; projectId = null; environment = null; path = null; restrictToBoundProject = true
            }
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            BitwardenKdfUpgrade.notifier = defaultNotifier
            BitwardenKdfUpgrade.forget(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(method: String = BitwardenAuthMethods.PASSWORD, options: Map<String, String> = mapOf(BitwardenAuthMethods.OPTION_EMAIL to mock.email)): SecretConnection {
        val connection = SecretConnection(
            id = "bw-${System.nanoTime()}",
            providerId = BitwardenProvider.ID,
            name = "Bitwarden ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = method,
            options = options,
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    /** Answers the sign-in's questions like a user: the master password, codes, a choice. Remembers every password array it handed out. */
    private inner class Interaction(
        val password: () -> String? = { mock.password },
        val code: (String) -> String? = { null },
        val pick: Int? = null,
        val browser: (String) -> Unit = {},
    ) : SignInInteraction {
        val handedOut = mutableListOf<CharArray>()
        val prompts = mutableListOf<String>()
        override fun openBrowser(url: String) = browser(url)
        override fun isCancelled() = false
        override val canChoose: Boolean get() = pick != null
        override fun <T : Any> choose(title: String, items: List<T>, text: (T) -> String, selected: T?): T? = items.firstOrNull { it == pick }
        override fun askPassword(title: String, prompt: String): CharArray? {
            prompts += prompt
            return password()?.toCharArray()?.also { handedOut += it }
        }
        override fun askText(title: String, prompt: String): String? {
            prompts += prompt
            return code(prompt)
        }
    }

    private fun signedIn(method: String = BitwardenAuthMethods.PASSWORD): SecretConnection {
        val connection = if (method == BitwardenAuthMethods.API_KEY) apiKeyConnection() else connection(method)
        SecretsService.getInstance().client(connection).signIn(Interaction())
        return connection
    }

    private fun apiKeyConnection(): SecretConnection {
        val connection = connection(BitwardenAuthMethods.API_KEY, emptyMap())
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), mock.apiClientId)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), mock.apiClientSecret)
        return connection
    }

    private fun scope(path: String, recursive: Boolean = false) = SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, path, recursive)

    private fun values(connection: SecretConnection, path: String) =
        SecretsService.getInstance().client(connection).listSecrets(scope(path)).associate { it.key to it.value.reveal() }

    private fun kind(call: () -> Unit): Kind = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e.kind
    }

    private fun session(connection: SecretConnection) = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!

    fun `test provider is registered with its grammar, presets and methods`() {
        val provider = SecretProvider.byScheme("bw")!!
        assertThat(provider).isInstanceOf(BitwardenProvider::class.java)
        assertThat(provider.referenceGrammar).isSameAs(BitwardenGrammar)
        assertThat(provider.switchesEnvironments).isFalse()
        assertThat(provider.namesIgnoreCase).isTrue()
        assertThat(provider.instancePresets.map { it.second }).containsExactly("https://vault.bitwarden.com", "https://vault.bitwarden.eu")
        assertThat(provider.authMethods.map { it.id }).containsExactly("password", "api-key", "sso", "cli-password", "cli-api-key", "cli-sso")
        provider.authMethods.forEach { assertThat(it.description).containsIgnoringCase("master password").contains("never stored").contains("password storage") }
        assertThat(provider.authMethod("sso")!!.description).contains("SSO enabled")
        // The CLI methods mirror the native ones, each with only its own fields
        fun fields(id: String) = provider.authMethod(id)!!.let { m -> m.options.map { it.key } to m.secretOptions.map { it.key } }
        assertThat(fields("cli-password")).isEqualTo(listOf("email", "bwPath") to emptyList<String>())
        assertThat(fields("cli-api-key")).isEqualTo(listOf("bwPath") to listOf("clientId", "clientSecret"))
        assertThat(fields("cli-sso")).isEqualTo(listOf("ssoIdentifier", "bwPath") to emptyList<String>())
        listOf("cli-password", "cli-api-key", "cli-sso").forEach {
            assertThat(provider.authMethod(it)!!.description).contains("about a second per bw call", "10 seconds", "600,000", "asks first")
        }
    }

    fun `test password sign-in derives the keys, wipes the password and stores only the session`() {
        val connection = connection()
        val interaction = Interaction()
        val account = SecretsService.getInstance().client(connection).signIn(interaction)
        assertThat(account).isEqualTo(mock.email)
        // The password array was handed back zeroed
        assertThat(interaction.handedOut).hasSize(1)
        assertThat(interaction.handedOut.single().all { it == '\u0000' }).isTrue()

        val session = session(connection)
        assertThat(session.refreshToken).isNotNull()
        assertThat(BitwardenCrypto.unb64(session.extra.getValue("userKey"))).isEqualTo(mock.userKey.bytes())
        assertThat(session.extra["userId"]).isEqualTo(mock.userId)
        // Neither the master password nor its hash is stored or sent anywhere but the token request
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).doesNotContain(mock.password).doesNotContain(mock.masterPasswordHash)
        assertThat(SecretsAppSettings.getInstance().state.toString()).doesNotContain(mock.password)
        assertThat(mock.requests.filter { mock.password in it.body || mock.password in it.path }).isEmpty()
        val token = mock.tokenRequests("password").single().form
        assertThat(token).containsEntry("client_id", "cli").containsEntry("scope", "api offline_access").containsEntry("deviceType", BitwardenNativeDeviceType())
        assertThat(token["deviceIdentifier"]).isEqualTo(cz.xprees.secrets.bitwarden.BitwardenApi.deviceId(connection.id))
        assertThat(mock.requests.first { it.path == "/identity/accounts/prelogin/password" }).isNotNull()

        SecretsService.getInstance().client(connection).signOut()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(BitwardenVaultMemory.get(connection.id)).isNull()
        assertThat(kind { values(connection, "/GitHub") }).isEqualTo(Kind.AUTH_REQUIRED)
    }

    private fun BitwardenNativeDeviceType() = cz.xprees.secrets.bitwarden.BitwardenApi.deviceType().toString()

    fun `test a wrong master password, a cancelled prompt and the old prelogin endpoint`() {
        val connection = connection()
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(Interaction(password = { "wrong" })) }
            .isInstanceOf(SecretProviderException::class.java).hasMessageContaining("refused the sign-in").hasMessageNotContaining("wrong")
        assertThat(kind { SecretsService.getInstance().client(connection).signIn(Interaction(password = { null })) }).isEqualTo(Kind.CANCELLED)
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()

        mock.newPrelogin = false
        SecretsService.getInstance().client(connection).signIn(Interaction())
        assertThat(mock.requests.map { it.path }).contains("/identity/accounts/prelogin")
    }

    fun `test two-step login with an authenticator app, then by email`() {
        mock.twoFactor += 0
        val connection = connection()
        SecretsService.getInstance().client(connection).signIn(Interaction(code = { BitwardenTotp.code(mock.totpSecret) }))
        val second = mock.tokenRequests("password").last().form
        assertThat(second).containsEntry("twoFactorProvider", "0").containsEntry("twoFactorRemember", "0")
        assertThat(values(connection, "/GitHub")).containsEntry("password", "gh-pass")

        // Both methods: the user picks email; the code is requested and entered
        mock.twoFactor += 1
        val prompts = mutableListOf<String>()
        SecretsService.getInstance().client(connection).signIn(Interaction(pick = 1, code = { prompts += it; mock.emailCode }))
        assertThat(mock.emailCodesSent).isEqualTo(1)
        assertThat(prompts.single()).contains("emailed").contains("d*@example.com")

        // Without an answer (headless): a clear failure, nothing stored anew
        assertThat(kind { SecretsService.getInstance().client(connection(BitwardenAuthMethods.PASSWORD)).signIn(Interaction()) }).isEqualTo(Kind.CANCELLED)
        // A wrong code is refused by the server
        assertThat(kind { SecretsService.getInstance().client(connection).signIn(Interaction(pick = 0, code = { "000000" })) }).isEqualTo(Kind.AUTH_REQUIRED)
    }

    fun `test new device verification`() {
        mock.newDeviceVerification = true
        val connection = connection()
        SecretsService.getInstance().client(connection).signIn(Interaction(code = { MockBitwarden.NEW_DEVICE_OTP }))
        assertThat(mock.tokenRequests("password").last().form).containsEntry("newDeviceOtp", MockBitwarden.NEW_DEVICE_OTP)
    }

    fun `test personal API key sign-in, and renewal with the stored key`() {
        mock.accessTokenLifetime = 30 // expires within the renewal margin: every use renews
        val connection = apiKeyConnection()
        val interaction = Interaction()
        assertThat(SecretsService.getInstance().client(connection).signIn(interaction)).isEqualTo(mock.email)
        assertThat(interaction.prompts.single()).contains(mock.email).contains("never stored")
        assertThat(session(connection).refreshToken).isNull()
        assertThat(values(connection, "/GitHub")).containsEntry("password", "gh-pass")
        assertThat(mock.tokenRequests("client_credentials").size).isGreaterThanOrEqualTo(2)

        // A personal key only: an organization key can't decrypt the vault
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), "organization.123")
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(Interaction()) }.hasMessageContaining("personal API key")
    }

    fun `test a wrong master password after an API key sign-in is asked again`() {
        val connection = apiKeyConnection()
        val answers = ArrayDeque(listOf("nope", mock.password))
        val interaction = Interaction(password = { answers.removeFirst() })
        SecretsService.getInstance().client(connection).signIn(interaction)
        assertThat(interaction.prompts).hasSize(2)
        assertThat(interaction.prompts[1]).contains("was wrong")
        assertThat(interaction.handedOut.all { chars -> chars.all { it == '\u0000' } }).isTrue()
    }

    fun `test single sign-on through the browser with PKCE`() {
        val connection = connection(BitwardenAuthMethods.SSO, mapOf(BitwardenAuthMethods.OPTION_SSO_IDENTIFIER to "acme"))
        var opened: String? = null
        var status = 0
        val interaction = Interaction(browser = { url -> opened = url; status = mock.completeSso(url) })
        assertThat(SecretsService.getInstance().client(connection).signIn(interaction)).isEqualTo(mock.email)
        assertThat(status).isEqualTo(200)
        assertThat(opened).startsWith(mock.baseUrl + "/#/sso?clientId=cli&redirectUri=http%3A%2F%2Flocalhost%3A80").contains("&identifier=acme").contains("codeChallenge=")
        val token = mock.tokenRequests("authorization_code").single().form
        assertThat(token["redirect_uri"]).matches("http://localhost:80(6[5-9]|70)")
        assertThat(values(connection, "/GitHub")).containsEntry("password", "gh-pass")
    }

    fun `test an expired session is refreshed, a 401 renews once, a dead refresh token signs out`() {
        val connection = signedIn()
        mock.revokeAccessTokens()
        assertThat(values(connection, "/GitHub")).containsEntry("password", "gh-pass")
        assertThat(mock.tokenRequests("refresh_token")).hasSize(1)

        // The stored refresh token stops working: AUTH_REQUIRED and the session is forgotten
        val stored = session(connection)
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, stored.copy(refreshToken = "dead", expiresAt = 0).toJson())
        SecretsService.getInstance().invalidate(connection.id)
        assertThat(kind { values(connection, "/GitHub") }).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    fun `test projects, folders and items as the tree maps them`() {
        val connection = signedIn()
        val client = SecretsService.getInstance().client(connection)
        assertThat(client.listProjects().single().id).isEqualTo("vault")
        assertThat(client.listProjects().single().name).contains(mock.email)
        // GitHub and github differ only in case: both listed by ID
        assertThat(client.listFolders(scope("/")).map { it.path }).hasSize(4).startsWith("/Engineering", "/Work").contains("/$github", "/" + mock.ciphers.keys.elementAt(2))
        assertThat(client.listFolders(scope("/Work")).map { it.path }).containsExactly("/Work/Prod", "/Work/Database")
        assertThat(client.listFolders(scope("/Engineering")).single().path).isEqualTo("/Engineering/Shared DB")
        assertThat(mock.syncs.get()).isEqualTo(1)
    }

    fun `test reading personal, organization and item-key items, the TOTP code and URIs`() {
        val connection = signedIn()
        val db = values(connection, "/Work/Database")
        assertThat(db).containsEntry("username", "admin").containsEntry("password", "db-pass").containsEntry("uri", "https://db.example.com")
            .containsEntry("API_KEY", "k-123").containsEntry("region", "eu").containsEntry("notes", "rotated monthly").doesNotContainKey("linked")
        assertThat(db["totp"]).isIn(BitwardenTotp.code(mock.totpSecret), BitwardenTotp.code(mock.totpSecret, System.currentTimeMillis() - 30_000))
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("password", "org-pass").containsEntry("TOKEN", "org-token")
        assertThat(values(connection, "/Work/Prod/Keyed")).containsEntry("SECRET", "item-key-secret")
        assertThat(values(connection, "/$keyed")).containsEntry("password", "keyed-pass")
        // One sync for all of it
        assertThat(mock.syncs.get()).isEqualTo(1)
    }

    fun `test launches resolve bw references, ambiguous names fail naming IDs`() {
        val connection = signedIn()
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = BitwardenProvider.PROJECT
            environment = BitwardenProvider.ENVIRONMENT
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "DB_PASSWORD" to "bw://Work/Database/password",
                    "ORG" to "bw://Engineering/Shared DB/TOKEN",
                    "BY_ID" to "bw://$keyed/SECRET",
                    "CASE" to "bw://work/database/API_KEY",
                    "ALL" to "bw://Work/Database/*",
                ),
            ),
        )
        assertThat(result.environment)
            .containsEntry("DB_PASSWORD", "db-pass")
            .containsEntry("ORG", "org-token")
            .containsEntry("BY_ID", "item-key-secret")
            .containsEntry("CASE", "k-123")
            .containsEntry("region", "eu")
            .doesNotContainKey("ALL")
        assertThat(mock.syncs.get()).isEqualTo(1)

        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("X" to "bw://GITHUB/password"))) }
            .hasMessageContaining("matches several items").hasMessageContaining(github).hasMessageNotContaining("gh-pass")
    }

    fun `test an item with legacy type 0 encryption is refused with a clear message`() {
        mock.ciphers.getValue(github).addProperty("name", "0.NQfjHLr6za7VQVAbrpL81w==|wfrjmyJ0bfwkQlySrhw8dA==")
        val connection = signedIn()
        assertThatThrownBy { values(connection, "/$github") }.hasMessageContaining("type 0")
        assertThat(SecretProvider.byId(BitwardenProvider.ID)!!.listingNote(connection)).contains(github).contains("type 0")
    }

    // ---- Writes ----

    fun `test a new value in an item is a hidden custom field, everything else is kept verbatim`() {
        val connection = signedIn()
        val before = JsonParser.parseString(mock.ciphers.getValue(database).toString()).asJsonObject
        SecretsService.getInstance().createSecret(connection, scope("/Work/Database"), "NEW_KEY", SecretValue("new-value"))
        val put = JsonParser.parseString(mock.puts().single().body).asJsonObject
        // Untouched values are sent exactly as read (the same ciphertext), the new one is type 2
        assertThat(put.get("name")).isEqualTo(before.get("name"))
        assertThat(put.getAsJsonObject("login")).isEqualTo(before.getAsJsonObject("login"))
        assertThat(put.get("favorite").asBoolean).isTrue()
        assertThat(put.get("unknownFutureField").asString).isEqualTo("kept as is")
        assertThat(put.getAsJsonArray("fields").take(3)).isEqualTo(before.getAsJsonArray("fields").toList())
        val added = put.getAsJsonArray("fields")[3].asJsonObject
        assertThat(added.get("type").asInt).isEqualTo(1)
        assertThat(added.get("value").asString).startsWith("2.")
        assertThat(put.get("lastKnownRevisionDate").asString).isEqualTo(before.get("revisionDate").asString)
        assertThat(put.has("attachments")).isFalse()

        assertThat(values(connection, "/Work/Database")).containsEntry("NEW_KEY", "new-value").containsEntry("API_KEY", "k-123")
        assertThatThrownBy { SecretsService.getInstance().createSecret(connection, scope("/Work/Database"), "API_KEY", SecretValue("x")) }
            .hasMessageContaining("already has a field")
        assertThatThrownBy { SecretsService.getInstance().createSecret(connection, scope("/Work/Database"), "password", SecretValue("x")) }
            .hasMessageContaining("already has a password")
    }

    fun `test a secret created in a folder, a collection or the root is a new login item`() {
        val connection = signedIn()
        val provider = SecretProvider.byId(BitwardenProvider.ID)!!
        // Whether a path is a folder comes from the last sync
        SecretsService.getInstance().client(connection).listFolders(scope("/"))
        assertThat(provider.createdSecretLocation(scope("/Work"), "STRIPE")).isEqualTo("/Work/STRIPE" to "password")
        assertThat(provider.createdSecretLocation(scope("/"), "STRIPE")).isEqualTo("/STRIPE" to "password")
        assertThat(provider.createdSecretLocation(scope("/Work/Database"), "X")).isEqualTo("/Work/Database" to "X")

        SecretsService.getInstance().createSecret(connection, scope("/Work"), "STRIPE", SecretValue("sk_live"), "billing")
        val created = mock.ciphers.entries.last()
        assertThat(created.value.get("folderId").asString).isEqualTo(work)
        assertThat(created.value.get("type").asInt).isEqualTo(1)
        assertThat(mock.plain(created.key, "name")).isEqualTo("STRIPE")
        assertThat(mock.plain(created.key, "login.password")).isEqualTo("sk_live")
        assertThat(mock.plain(created.key, "notes")).isEqualTo("billing")
        assertThat(values(connection, "/Work/STRIPE")).containsEntry("password", "sk_live")

        SecretsService.getInstance().createSecret(connection, scope("/Engineering"), "ORG_SECRET", SecretValue("o"))
        val org = mock.ciphers.entries.last()
        assertThat(org.value.get("organizationId").asString).isEqualTo(mock.orgId)
        assertThat(org.value.getAsJsonArray("collectionIds").map { it.asString }).containsExactly(engineering)
        assertThat(mock.requests.last { it.method == "POST" }.path).isEqualTo("/api/ciphers/create")
        assertThat(BitwardenCrypto.decryptString(org.value.get("name").asString, mock.orgKey)).isEqualTo("ORG_SECRET")

        SecretsService.getInstance().createSecret(connection, scope("/"), "ROOT", SecretValue("r"))
        assertThat(values(connection, "/ROOT")).containsEntry("password", "r")
        assertThatThrownBy { SecretsService.getInstance().createSecret(connection, scope("/Work"), "database", SecretValue("x")) }
            .hasMessageContaining("already has an item")
    }

    fun `test updating, renaming and deleting values`() {
        val connection = signedIn()
        val service = SecretsService.getInstance()
        service.updateSecret(connection, scope("/Work/Database"), "password", SecretValue("db-pass-2"))
        assertThat(mock.plain(database, "login.password")).isEqualTo("db-pass-2")
        // The replaced password went to the item's history
        assertThat(mock.plain(database, "passwordHistory[0].password")).isEqualTo("db-pass")
        assertThat(mock.plain(database, "notes")).isEqualTo("rotated monthly")

        service.updateSecret(connection, scope("/Work/Database"), "API_KEY", SecretValue("k-2"), comment = "new notes", newKey = "API_TOKEN")
        assertThat(mock.fieldNames(database)).containsExactly("API_TOKEN", "region", "linked")
        assertThat(mock.plain(database, "fields[0].value")).isEqualTo("k-2")
        assertThat(mock.plain(database, "notes")).isEqualTo("new notes")
        assertThatThrownBy { service.updateSecret(connection, scope("/Work/Database"), "password", SecretValue("x"), newKey = "pw") }
            .hasMessageContaining("built-in value").matches { (it as SecretProviderException).kind == Kind.CONFIGURATION }
        assertThatThrownBy { service.updateSecret(connection, scope("/Work/Database"), "region", SecretValue("x"), newKey = "API_TOKEN") }
            .hasMessageContaining("already has \"API_TOKEN\"")

        service.updateSecret(connection, scope("/Work/Database"), "uri", SecretValue("https://new.example.com"))
        assertThat(mock.plain(database, "login.uris[0].uri")).isEqualTo("https://new.example.com")
        assertThat(mock.plain(database, "login.uris[0].uriChecksum"))
            .isEqualTo(BitwardenCrypto.b64(BitwardenCrypto.sha256("https://new.example.com".toByteArray())))

        assertThat(service.deleteSecrets(connection, scope("/Work/Database"), listOf("region", "username")).values.all { it.isSuccess }).isTrue()
        assertThat(mock.fieldNames(database)).containsExactly("API_TOKEN", "linked")
        assertThat(mock.plain(database, "login.username")).isNull()
        assertThat(values(connection, "/Work/Database")).doesNotContainKeys("region", "username").containsKey("API_TOKEN")
        assertThat(service.deleteSecrets(connection, scope("/Work"), listOf("Database")).values.single().exceptionOrNull())
            .hasMessageContaining("doesn't delete Bitwarden items")
    }

    private fun history(id: String): List<String> =
        (0 until (mock.ciphers.getValue(id).get("passwordHistory")?.takeIf { it.isJsonArray }?.asJsonArray?.size() ?: 0))
            .map { mock.plain(id, "passwordHistory[$it].password")!! }

    fun `test hidden fields that are replaced or removed go to the password history as Bitwarden keeps it`() {
        val connection = signedIn()
        val service = SecretsService.getInstance()
        val item = mock.addItem(
            "History", folderId = work, password = "p0",
            fields = listOf(MockBitwarden.Field("TOKEN", "t-1"), MockBitwarden.Field("EMPTY", null), MockBitwarden.Field("PLAIN", "text", 0), MockBitwarden.Field("GONE", "g-1")),
        )
        // A new value of a hidden field: "name: old value" first in the history
        service.updateSecret(connection, scope("/Work/History"), "TOKEN", SecretValue("t-2"))
        assertThat(history(item)).containsExactly("TOKEN: t-1")
        // Text fields and hidden fields without a value have no history; the same value adds nothing
        service.updateSecret(connection, scope("/Work/History"), "PLAIN", SecretValue("text-2"))
        service.updateSecret(connection, scope("/Work/History"), "EMPTY", SecretValue("e"))
        service.updateSecret(connection, scope("/Work/History"), "TOKEN", SecretValue("t-2"))
        assertThat(history(item)).containsExactly("TOKEN: t-1")
        // Removed and renamed hidden fields count as replaced
        service.deleteSecrets(connection, scope("/Work/History"), listOf("GONE"))
        service.updateSecret(connection, scope("/Work/History"), "EMPTY", SecretValue("e"), newKey = "RENAMED")
        assertThat(history(item)).containsExactly("EMPTY: e", "GONE: g-1", "TOKEN: t-1")
        // A password and a field in one save: the field before the password, as Bitwarden orders them; newest five kept
        service.updateSecret(connection, scope("/Work/History"), "password", SecretValue("p1"))
        val moving = service.client(connection).listSecrets(scope("/Work/History")).filter { it.key == "TOKEN" || it.key == "password" }
        service.moveSecrets(connection, scope("/Work/History"), moving, scope("/Work/Database"), overwrite = true)
        assertThat(history(item)).containsExactly("TOKEN: t-2", "p1", "p0", "EMPTY: e", "GONE: g-1")
        // Everything stays type 2, encrypted with the item's key
        val stored = mock.ciphers.getValue(item).getAsJsonArray("passwordHistory").map { it.asJsonObject }
        assertThat(stored).allMatch { it.get("password").asString.startsWith("2.") && it.get("lastUsedDate").asString.isNotEmpty() }
        assertThat(mock.ciphers.getValue(item).getAsJsonObject("login").get("passwordRevisionDate")).isNotNull()
    }

    fun `test writes to item-key and organization items keep their key and collections`() {
        val connection = signedIn()
        SecretsService.getInstance().updateSecret(connection, scope("/Work/Prod/Keyed"), "SECRET", SecretValue("rotated"))
        val keyedJson = mock.ciphers.getValue(keyed)
        // Encrypted with the item's own key, not the user key
        assertThat(mock.plain(keyed, "fields[0].value")).isEqualTo("rotated")
        assertThatThrownBy { BitwardenCrypto.decryptString(keyedJson.getAsJsonArray("fields")[0].asJsonObject.get("value").asString, mock.userKey) }
            .hasMessageContaining("MAC")

        SecretsService.getInstance().createSecret(connection, scope("/Engineering/Shared DB"), "EXTRA", SecretValue("e"))
        val sharedJson = mock.ciphers.getValue(shared)
        assertThat(sharedJson.get("organizationId").asString).isEqualTo(mock.orgId)
        assertThat(sharedJson.getAsJsonArray("collectionIds").map { it.asString }).containsExactly(engineering)
        assertThat(mock.plain(shared, "fields[1].value")).isEqualTo("e")
    }

    fun `test moving and copying values between items`() {
        val connection = signedIn()
        val service = SecretsService.getInstance()
        val entries = service.secrets(connection, scope("/Work/Database"), fresh = true).filter { it.key in setOf("API_KEY", "totp") }
        val copied = service.copySecrets(connection, scope("/Work/Database"), entries, scope("/Work/Prod/Keyed"))
        assertThat(copied.copied).containsExactlyInAnyOrder("API_KEY", "totp")
        // The TOTP seed is copied, not its current code
        assertThat(mock.plain(keyed, "login.totp")).isEqualTo(mock.totpSecret)
        assertThat(mock.plain(keyed, "fields[1].value")).isEqualTo("k-123")
        assertThat(service.copySecrets(connection, scope("/Work/Database"), entries, scope("/Work/Prod/Keyed")).failed.keys).containsExactlyInAnyOrder("API_KEY", "totp")

        val moved = service.moveSecrets(connection, scope("/Work/Database"), entries.filter { it.key == "API_KEY" }, scope("/GitHub"), overwrite = false)
        assertThat(moved.moved).containsExactly("API_KEY")
        assertThat(mock.fieldNames(database)).doesNotContain("API_KEY")
        assertThat(values(connection, "/GitHub")).containsEntry("API_KEY", "k-123")
        assertThatThrownBy { service.moveSecrets(connection, scope("/Work/Prod/Keyed"), entries.filter { it.key == "API_KEY" }, scope("/GitHub"), overwrite = false) }
            .hasMessageContaining("Tick Overwrite")
        assertThatThrownBy { service.moveSecrets(connection, scope("/GitHub"), entries.filter { it.key == "API_KEY" }, scope("/Work"), overwrite = true) }
            .hasMessageContaining("Choose an item")
    }

    fun `test a change made elsewhere meanwhile is refused, the read-only setting is honoured`() {
        val connection = signedIn()
        val edit = cz.xprees.secrets.bitwarden.BitwardenNative(connection).edit(github)
        mock.ciphers.getValue(github).addProperty("revisionDate", "2030-01-01T00:00:00Z")
        edit.setBuiltin(cz.xprees.secrets.bitwarden.BwBuiltin.PASSWORD, "x")
        assertThatThrownBy { cz.xprees.secrets.bitwarden.BitwardenNative(connection).save(edit) }
            .hasMessageContaining("changed in Bitwarden since it was read")

        SecretsAppSettings.getInstance().state.readOnly = true
        val puts = mock.puts().size
        assertThatThrownBy { SecretsService.getInstance().updateSecret(connection, scope("/GitHub"), "password", SecretValue("y")) }
            .isInstanceOf(SecretProviderException::class.java)
        assertThat(mock.puts()).hasSize(puts)
    }

    fun `test the dashboard opens the item in the web vault`() {
        val connection = signedIn()
        SecretsService.getInstance().client(connection).listSecrets(scope("/GitHub"))
        val provider = SecretProvider.byId(BitwardenProvider.ID)!!
        assertThat(provider.dashboardUrl(connection, scope("/GitHub"))).isEqualTo("${mock.baseUrl}/#/vault?itemId=$github")
        assertThat(provider.dashboardUrl(connection, null)).isEqualTo("${mock.baseUrl}/#/vault")
        assertThat(provider.dashboardUrl(connection.copy(baseUrl = "https://vault.bitwarden.eu"), null)).isEqualTo("https://vault.bitwarden.eu/#/vault")
    }

    fun `test references parse through the registered grammar`() {
        val ref = SecretReference.parse("bw://Work/Database/password", listOf("bw"))!!
        assertThat(ref.path).isEqualTo("/Work/Database")
    }
}
