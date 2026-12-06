package cz.xprees.secrets

import com.google.gson.JsonParser
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenCli
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.nio.file.Files
import java.nio.file.Path

/** The Bitwarden CLI backend against [FakeBw]: what reaches `bw`'s command line and environment, and the flows on top of it. */
class BitwardenCliPlatformTest : BasePlatformTestCase() {
    private lateinit var temp: Path
    private lateinit var bw: FakeBw

    /** Answers prelogin for the KDF consent (the fake bw doesn't talk to it). */
    private lateinit var mock: MockBitwarden
    private val connections = mutableListOf<SecretConnection>()

    override fun setUp() {
        super.setUp()
        temp = Files.createTempDirectory("envbridge-bw-test")
        bw = FakeBw(temp.resolve("fake"))
        mock = MockBitwarden().apply { preloginIterations = 600_000 }
        BitwardenCli.appDataRoot = temp.resolve("appdata")
        BitwardenCli.timeoutOverrideMs = 20_000
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            BitwardenCli.appDataRoot = null
            BitwardenCli.timeoutOverrideMs = null
            temp.toFile().deleteRecursively()
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(
        options: Map<String, String> = mapOf(BitwardenAuthMethods.OPTION_EMAIL to "alice@example.com"),
        bwPath: String? = bw.executable.toString(),
        method: String = BitwardenAuthMethods.CLI_PASSWORD,
        baseUrl: String = mock.baseUrl,
    ): SecretConnection {
        val connection = SecretConnection(
            id = "bw-cli-${System.nanoTime()}",
            providerId = BitwardenProvider.ID,
            name = "Bitwarden CLI ${connections.size}",
            baseUrl = baseUrl,
            authMethodId = method,
            options = options + listOfNotNull(bwPath?.let { BitwardenAuthMethods.OPTION_BW_PATH to it }),
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private inner class Interaction(val password: String? = bw.password, val code: String? = null, val pick: Int? = null, val agree: Boolean = true) : SignInInteraction {
        /** After agreeing, the (real) bw would raise the KDF: prelogin then tells 600,000. */
        var raisesKdf = false
        val handedOut = mutableListOf<CharArray>()
        val prompts = mutableListOf<String>()
        val confirms = mutableListOf<String>()
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override val canChoose: Boolean get() = pick != null
        override fun <T : Any> choose(title: String, items: List<T>, text: (T) -> String, selected: T?): T? = items.firstOrNull { it == pick }
        override fun askPassword(title: String, prompt: String): CharArray? = password?.toCharArray()?.also { handedOut += it; prompts += prompt }
        override fun askText(title: String, prompt: String): String? = code.also { prompts += prompt }
        override fun confirm(title: String, message: String, confirmText: String): Boolean = agree.also {
            confirms += "$title\n$message\n$confirmText"
            if (agree && raisesKdf) mock.preloginIterations = 600_000
        }
    }

    private fun scope(path: String) = SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, path)

    private fun values(connection: SecretConnection, path: String) =
        SecretsService.getInstance().client(connection).listSecrets(scope(path)).associate { it.key to it.value.reveal() }

    private fun signedIn(): SecretConnection = connection().also { SecretsService.getInstance().client(it).signIn(Interaction()) }

    /** Neither the master password, the session key, the API key nor a written value is ever on bw's command line. */
    private fun assertNothingSecretOnCommandLines(vararg values: String) {
        val args = bw.args().joinToString("\n")
        (listOf(bw.password, bw.session, bw.clientSecret) + values).forEach { assertThat(args).doesNotContain(it) }
    }

    fun `test email and master password sign-in hands the password and session to bw only in its environment`() {
        val connection = connection()
        val interaction = Interaction()
        assertThat(SecretsService.getInstance().client(connection).signIn(interaction)).isEqualTo("alice@example.com")

        assertThat(bw.args()).startsWith("logout", "config server ${mock.baseUrl}")
        // The account's KDF is at 600,000 rounds: bw changes nothing, so nobody is asked
        assertThat(interaction.confirms).isEmpty()
        val login = bw.args().indexOfFirst { it.startsWith("login ") }
        assertThat(bw.args()[login]).matches("login alice@example\\.com --passwordenv ENVBRIDGE_BW_[0-9A-F]{16} --raw")
        val env = bw.envs()[login]
        assertThat(env).contains("pw=${bw.password}", "session=unset", "nointeraction=true")
        // Each process has its own data directory under the IDE's system directory, the connection's
        assertThat(env).contains("dir=" + temp.resolve("appdata").resolve(connection.id))
        // ... and no other BW_* variable reaches bw
        assertThat(bw.envs()).allMatch { it.contains("dir=" + temp.resolve("appdata").resolve(connection.id) + " ") && it.endsWith("other=") }
        // The password is only in that one process's environment, under a new name each time
        assertThat(bw.envs().filterIndexed { i, _ -> i != login }).noneMatch { it.contains("pw=${bw.password}") }
        assertNothingSecretOnCommandLines()
        // The session key is kept in the password storage and handed over in BW_SESSION
        assertThat(TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!.accessToken).isEqualTo(bw.session)
        assertThat(bw.envs().last()).contains("session=${bw.session}")
        assertThat(interaction.handedOut.single().all { it == '\u0000' }).isTrue()
    }

    fun `test two-step login asks for the code and passes it with the method`() {
        bw.twoFactorCode = "123456"
        val connection = connection()
        val interaction = Interaction(code = "123 456")
        SecretsService.getInstance().client(connection).signIn(interaction)
        assertThat(bw.args().filter { it.startsWith("login") }.last()).matches("login alice@example\\.com --passwordenv ENVBRIDGE_BW_\\w+ --method 0 --code 123456 --raw")
        assertThat(interaction.prompts.last()).contains("authenticator")
        assertThat(interaction.handedOut.single().all { it == '\u0000' }).isTrue()
        // Email: bw is asked once without a code (the server sends one), then with it
        bw.twoFactorCode = "654321"
        Files.delete(bw.log)
        SecretsService.getInstance().client(connection).signIn(Interaction(code = "654321", pick = 1))
        assertThat(bw.args().filter { it.startsWith("login") }.map { it.replace(Regex("ENVBRIDGE_BW_\\w+"), "V") })
            .containsExactly("login alice@example.com --passwordenv V --raw", "login alice@example.com --passwordenv V --method 1 --raw", "login alice@example.com --passwordenv V --method 1 --code 654321 --raw")
        // No code to give: cancelled, nothing stored
        assertThatThrownBy { SecretsService.getInstance().client(connection(mapOf(BitwardenAuthMethods.OPTION_EMAIL to "alice@example.com"))).signIn(Interaction()) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }
    }

    private fun apiKeyConnection(): SecretConnection = connection(emptyMap(), method = BitwardenAuthMethods.CLI_API_KEY).also { connection ->
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), bw.clientId)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), bw.clientSecret)
    }

    fun `test the personal API key goes to bw in its variables, then the vault is unlocked`() {
        val connection = connection(emptyMap(), method = BitwardenAuthMethods.CLI_API_KEY)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), bw.clientId)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), bw.clientSecret)
        val interaction = Interaction()
        SecretsService.getInstance().client(connection).signIn(interaction)
        val login = bw.args().indexOf("login --apikey")
        assertThat(bw.envs()[login]).contains("clientid=${bw.clientId}", "clientsecret=${bw.clientSecret}")
        assertThat(bw.args().subList(login + 1, bw.args().size)).startsWith("status")
        assertThat(bw.args()[login + 2]).matches("unlock --passwordenv ENVBRIDGE_BW_\\w+ --raw")
        // The master password prompt names the account bw reported
        assertThat(interaction.prompts.single()).contains("alice@example.com")
        assertThat(bw.envs().filterIndexed { i, _ -> i != login }).allMatch { it.contains("clientsecret=unset") }
        assertNothingSecretOnCommandLines()
        assertThat(values(connection, "/Work/Database")).containsEntry("password", "db-pass")
    }

    fun `test a wrong master password is asked again, then fails`() {
        val connection = apiKeyConnection()
        val interaction = Interaction(password = "wrong")
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(interaction) }
            .matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }.hasMessageNotContaining("wrong")
        assertThat(interaction.prompts).hasSize(3)
        assertThat(interaction.prompts[1]).startsWith("The master password was wrong")
        assertThat(interaction.handedOut).allMatch { a -> a.all { it == '\u0000' } }
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    fun `test single sign-on runs bw login --sso with the identifier, then unlocks`() {
        val connection = connection(mapOf(BitwardenAuthMethods.OPTION_SSO_IDENTIFIER to "acme"), method = BitwardenAuthMethods.CLI_SSO)
        SecretsService.getInstance().client(connection).signIn(Interaction())
        assertThat(bw.args()).contains("login --sso acme")
        assertThat(bw.args()[bw.args().indexOf("login --sso acme") + 2]).startsWith("unlock --passwordenv")
    }

    fun `test a weak KDF needs consent before bw logs in, and Cancel stops before the login`() {
        mock.preloginIterations = 100_000
        val connection = connection()
        val refusing = Interaction(agree = false)
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(refusing) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }
        // Asked once, before bw got the password: it never logged in
        assertThat(refusing.confirms.single()).contains("alice@example.com", "100,000 PBKDF2 rounds", "permanently raises", "600,000 rounds")
            .contains("master password and your vault stay the same", "other devices are logged out", "built-in sign-in methods")
        assertThat(bw.args()).noneMatch { it.startsWith("login") }
        assertThat(refusing.handedOut).isEmpty()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        // The prelogin went to the connection's server, for the configured email
        assertThat(mock.requests.filter { it.path.startsWith("/identity/accounts/prelogin") }.map { it.body }).allMatch { it.contains("alice@example.com") }

        // Agreed: bw raises the KDF while logging in and loses its session doing so; EnvBridge signs in once more
        bw.upgradeKdf = true
        Files.delete(bw.log)
        val agreeing = Interaction().apply { raisesKdf = true }
        SecretsService.getInstance().client(connection).signIn(agreeing)
        assertThat(agreeing.confirms).hasSize(1)
        assertThat(bw.args().filter { it.startsWith("login") || it == "logout" }.map { it.substringBefore(" --") })
            .containsExactly("logout", "login alice@example.com", "logout", "login alice@example.com")
        assertThat(agreeing.prompts).hasSize(2)
        assertThat(agreeing.prompts.last()).startsWith("Bitwarden raised the account's password hashing and signed out every device.")
        assertThat(agreeing.handedOut).allMatch { a -> a.all { it == '\u0000' } }
        assertThat(TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!.accessToken).isEqualTo(bw.session)
    }

    fun `test with the API key an upgrade during the unlock logs in and unlocks once more`() {
        mock.preloginIterations = 100_000
        bw.upgradeKdf = true
        val connection = apiKeyConnection()
        val interaction = Interaction().apply { raisesKdf = true }
        SecretsService.getInstance().client(connection).signIn(interaction)
        assertThat(interaction.confirms).hasSize(1)
        assertThat(bw.args().filter { it.startsWith("login") || it.startsWith("unlock") }.map { it.substringBefore(" --passwordenv") })
            .containsExactly("login --apikey", "unlock", "login --apikey", "unlock")
        assertThat(interaction.prompts.last()).startsWith("Bitwarden raised")
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNotNull()
    }

    fun `test with the API key the consent comes after the login, and Cancel logs bw out before the unlock`() {
        mock.preloginIterations = 100_000
        val connection = apiKeyConnection()
        val refusing = Interaction(agree = false)
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(refusing) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }
        assertThat(bw.args().drop(2)).containsExactly("login --apikey", "status", "logout")
        assertThat(refusing.confirms.single()).contains("alice@example.com", "100,000")
        assertThat(refusing.handedOut).isEmpty()
    }

    fun `test KDF settings that cant be read are asked about as well`() {
        val connection = connection(baseUrl = "https://127.0.0.1:1")
        val refusing = Interaction(agree = false)
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(refusing) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }
        assertThat(refusing.confirms.single()).contains("couldn't read the account's password hashing settings", "600,000")
        assertThat(bw.args()).noneMatch { it.startsWith("login") }
    }

    fun `test the vault is read from the CLI lists, trashed items and linked fields left out`() {
        val connection = signedIn()
        val client = SecretsService.getInstance().client(connection)
        assertThat(client.listFolders(scope("/")).map { it.path }).contains("/Engineering", "/Work").doesNotContain("/Old", "/No Folder")
        assertThat(values(connection, "/Work/Database")).containsEntry("username", "admin").containsEntry("password", "db-pass")
            .containsEntry("uri", "https://db.example.com").containsEntry("notes", "rotated").containsEntry("API_KEY", "k-123").doesNotContainKey("user")
        assertThat(values(connection, "/Engineering/Shared DB")).containsEntry("TOKEN", "org-token")
        assertThat(bw.args()).contains("sync", "list items", "list folders", "list collections", "list organizations")
        assertThat(bw.envs().filterIndexed { i, _ -> bw.args()[i].startsWith("list") }).allMatch { it.contains("session=${bw.session}") }
    }

    fun `test writes send the item JSON on stdin and keep everything else`() {
        val connection = signedIn()
        val service = SecretsService.getInstance()
        service.updateSecret(connection, scope("/Work/Database"), "password", SecretValue("new-pass-value"))
        val edited = JsonParser.parseString(bw.written("edited-i-db.json")).asJsonObject
        assertThat(edited.getAsJsonObject("login").get("password").asString).isEqualTo("new-pass-value")
        assertThat(edited.getAsJsonObject("login").get("username").asString).isEqualTo("admin")
        assertThat(edited.getAsJsonArray("fields").map { it.asJsonObject.get("name").asString }).containsExactly("API_KEY", "user")
        // bw keeps the password history itself: nothing added here
        assertThat(edited.getAsJsonArray("passwordHistory")).isEmpty()
        assertThat(edited.get("revisionDate").asString).isEqualTo("2026-01-01T00:00:00.000Z")

        service.createSecret(connection, scope("/Work/Database"), "NEW_FIELD", SecretValue("field-value"))
        val added = JsonParser.parseString(bw.written("edited-i-db.json")).asJsonObject.getAsJsonArray("fields").last().asJsonObject
        assertThat(added.get("name").asString to added.get("value").asString).isEqualTo("NEW_FIELD" to "field-value")
        assertThat(added.get("type").asInt).isEqualTo(1)

        service.createSecret(connection, scope("/Engineering"), "STRIPE", SecretValue("sk-created"), "billing")
        val created = JsonParser.parseString(bw.written("created.json")).asJsonObject
        assertThat(created.get("name").asString).isEqualTo("STRIPE")
        assertThat(created.getAsJsonObject("login").get("password").asString).isEqualTo("sk-created")
        assertThat(created.get("organizationId").asString).isEqualTo("o-1")
        assertThat(created.getAsJsonArray("collectionIds").map { it.asString }).containsExactly("c-eng")
        assertThat(created.get("notes").asString).isEqualTo("billing")

        assertThat(bw.args().filter { it.startsWith("edit") || it.startsWith("create") }).containsExactly("edit item i-db", "edit item i-db", "create item")
        assertNothingSecretOnCommandLines("new-pass-value", "field-value", "sk-created")
    }

    fun `test a conflicting save is refused with a clear message`() {
        val connection = signedIn()
        Files.writeString(bw.dir.resolve("conflict"), "")
        assertThatThrownBy { SecretsService.getInstance().updateSecret(connection, scope("/Work/Database"), "password", SecretValue("x")) }
            .matches { (it as SecretProviderException).kind == Kind.CONFIGURATION }.hasMessageContaining("changed in Bitwarden since it was read")
    }

    fun `test a session bw no longer accepts needs a new sign-in`() {
        val connection = signedIn()
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, TokenSet(accessToken = "stale", account = "alice@example.com").toJson())
        assertThatThrownBy { values(connection, "/Work/Database") }.matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    fun `test sign-out logs bw out and deletes its directory`() {
        val connection = signedIn()
        val dir = temp.resolve("appdata").resolve(connection.id)
        assertThat(dir).isDirectory()
        SecretsService.getInstance().client(connection).signOut()
        assertThat(bw.args().last()).isEqualTo("logout")
        assertThat(dir).doesNotExist()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    fun `test a missing bw says how to install it`() {
        val connection = connection(bwPath = temp.resolve("nowhere/bw").toString())
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(Interaction()) }
            .matches { (it as SecretProviderException).kind == Kind.CONFIGURATION }.hasMessageContaining("was not found").hasMessageContaining("npm install -g @bitwarden/cli")
    }

    fun `test the CLI error output is shortened and classified`() {
        val noisy = """
            Unable to fetch ServerConfig from https://api.bitwarden.com ErrorResponse {
              response: { Message: 'blocked' },
              statusCode: 403
            }
                at NodeApiService.fetch (bw.js:1:1)
            Vault is locked.
        """.trimIndent()
        val e = BitwardenCli.failure(noisy, "list items")
        assertThat(e.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(e.message).isEqualTo("Bitwarden CLI (bw list items): Vault is locked.")
        assertThat(BitwardenCli.failure("Error: Insecure URL not allowed. All URLs must use HTTPS.", "login").message).contains("https://")
        assertThat(BitwardenCli.failure("Not found.", "get item").kind).isEqualTo(Kind.NOT_FOUND)
        assertThat(BitwardenCli.failure("FetchError: request to https://x failed, reason: connect ECONNREFUSED", "sync").kind).isEqualTo(Kind.NETWORK)
        val refused = try {
            BitwardenCli.positional("--session")
            null
        } catch (e: SecretProviderException) {
            e.kind
        }
        assertThat(refused).isEqualTo(Kind.CONFIGURATION)
    }
}
