package cz.xprees.secrets.integration

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.util.net.ssl.CertificateManager
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenCli
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.Jwt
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
import java.io.ByteArrayInputStream
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.UUID
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * The Bitwarden provider's CLI backend with the real Bitwarden CLI (`bw`, pinned in CI) against Vaultwarden over HTTPS (`bw`
 * refuses plain http://): sign-in with email and master password, with an authenticator code, with the personal API key; reads
 * and writes through `bw`. Skipped when `bw` isn't installed (`ENVBRIDGE_IT_BW_PATH`, else PATH).
 *
 * The accounts use PBKDF2 with 600,000 iterations, Bitwarden's default: `bw` raises weaker settings of an account it signs in
 * to (and that invalidates the session it just made).
 */
class BitwardenCliIntegrationTest : BasePlatformTestCase() {
    private val connections = mutableListOf<SecretConnection>()
    private lateinit var temp: Path

    private val baseUrl get() = IntegrationEnv.require("ENVBRIDGE_IT_VAULTWARDEN_TLS_URL")
    private val ca get() = IntegrationEnv.require("ENVBRIDGE_IT_VAULTWARDEN_CA")
    private val bwPath: String? get() = IntegrationEnv.get("ENVBRIDGE_IT_BW_PATH") ?: BitwardenCli.findOnPath()?.toString()

    override fun setUp() {
        super.setUp()
        temp = Files.createTempDirectory("envbridge-bw-it")
        BitwardenCli.appDataRoot = temp
        // bw trusts the throwaway server's certificate; it talks to 127.0.0.1 directly, never through a proxy
        // ... and so does the IDE (EnvBridge reads the account's KDF settings itself before bw signs in)
        CertificateManager.getInstance().customTrustManager.addCertificate(certificate)
        BitwardenCli.environmentOverrides = mapOf("NODE_EXTRA_CA_CERTS" to ca, "HTTPS_PROXY" to null, "https_proxy" to null, "HTTP_PROXY" to null, "http_proxy" to null)
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            BitwardenCli.appDataRoot = null
            BitwardenCli.environmentOverrides = emptyMap()
            CertificateManager.getInstance().customTrustManager.removeCertificate(certificate)
            temp.toFile().deleteRecursively()
        } finally {
            super.tearDown()
        }
    }

    private fun available(): Boolean {
        if (bwPath != null) return true
        println("SKIPPED ${javaClass.simpleName}.$name: the Bitwarden CLI (bw) is not installed; set ENVBRIDGE_IT_BW_PATH or put bw on PATH")
        return false
    }

    // ---- Accounts, made through Vaultwarden's API over HTTPS ----

    private class Account(val email: String, val password: String, val userKey: SymmetricKey, var kdf: BitwardenCrypto.Kdf) {
        lateinit var token: String
        lateinit var userId: String
    }

    private val certificate: X509Certificate by lazy {
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(Files.readAllBytes(Path.of(ca)))) as X509Certificate
    }

    private val http: HttpClient by lazy {
        val cert = certificate
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("vaultwarden-it", cert) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
        HttpClient.newBuilder().sslContext(ssl).proxy(java.net.ProxySelector.of(null)).build()
    }

    private fun call(method: String, path: String, body: String?, token: String? = null, form: Boolean = false): JsonObject {
        val request = HttpRequest.newBuilder(URI.create(baseUrl + path))
            .header("Accept", "application/json").header("Device-Type", "25").header("Bitwarden-Client-Name", "cli").header("Bitwarden-Client-Version", "2026.11.1")
            .apply {
                token?.let { header("Authorization", "Bearer $it") }
                if (body != null) header("Content-Type", if (form) "application/x-www-form-urlencoded" else "application/json")
            }
            .method(method, body?.let { HttpRequest.BodyPublishers.ofString(it) } ?: HttpRequest.BodyPublishers.noBody())
            .build()
        val response = http.send(request, HttpResponse.BodyHandlers.ofString())
        check(response.statusCode() in 200..299) { "$method $path: HTTP ${response.statusCode()} ${response.body().take(300)}" }
        val parsed = response.body().takeIf { it.isNotBlank() }?.let { JsonParser.parseString(it) }
        return when {
            parsed == null -> JsonObject()
            parsed.isJsonObject -> parsed.asJsonObject
            else -> JsonObject().apply { add("value", parsed) }
        }
    }

    private fun hash(account: Account): String {
        val masterKey = BitwardenCrypto.masterKey(account.password.toCharArray(), account.email, account.kdf)
        return BitwardenCrypto.masterPasswordHash(masterKey, account.password.toCharArray())
    }

    /** Registers an account (keys generated here, as Bitwarden's clients do), signs it in over the API and adds a folder "Work". */
    private fun register(kdf: BitwardenCrypto.Kdf = KDF): Account {
        val account = Account("cli-${UUID.randomUUID().toString().take(8)}@example.com", "cli-master-${UUID.randomUUID()}", SymmetricKey.generate(), kdf)
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val verification = call("POST", "/identity/accounts/register/send-verification-email", """{"email":"${account.email}","name":"EnvBridge IT"}""").get("value").asString
        val masterKey = BitwardenCrypto.masterKey(account.password.toCharArray(), account.email, kdf)
        call(
            "POST", "/identity/accounts/register/finish",
            JsonObject().apply {
                addProperty("email", account.email)
                addProperty("emailVerificationToken", verification)
                addProperty("kdf", 0)
                addProperty("kdfIterations", maxOf(kdf.iterations, VaultwardenDatabase.MINIMUM_ITERATIONS))
                addProperty("masterPasswordHash", hash(account))
                addProperty("key", BitwardenCrypto.encrypt(account.userKey.bytes(), BitwardenCrypto.stretch(masterKey)))
                add("keys", JsonObject().apply {
                    addProperty("encryptedPrivateKey", BitwardenCrypto.encrypt(rsa.private.encoded, account.userKey))
                    addProperty("publicKey", BitwardenCrypto.b64(rsa.public.encoded))
                })
            }.toString(),
        )
        // No server registers weaker settings any more: such an account is an old one
        if (kdf.iterations < VaultwardenDatabase.MINIMUM_ITERATIONS) VaultwardenDatabase.setKdfIterations(VaultwardenDatabase.HTTPS, account.email, kdf.iterations)
        fun enc(v: String) = URLEncoder.encode(v, StandardCharsets.UTF_8)
        val form = "grant_type=password&username=${enc(account.email)}&password=${enc(hash(account))}&scope=${enc("api offline_access")}&client_id=cli" +
            "&deviceType=25&deviceIdentifier=${UUID.randomUUID()}&deviceName=it"
        account.token = call("POST", "/identity/connect/token", form, form = true).get("access_token").asString
        account.userId = Jwt.stringClaim(account.token, "sub") ?: error("no sub")
        call("POST", "/api/folders", JsonObject().apply { addProperty("name", BitwardenCrypto.encryptString("Work", account.userKey)) }.toString(), account.token)
        return account
    }

    private fun connection(options: Map<String, String>, method: String = BitwardenAuthMethods.CLI_PASSWORD): SecretConnection {
        val connection = SecretConnection(
            "it-bw-cli-${System.nanoTime()}", BitwardenProvider.ID, "Vaultwarden CLI ${connections.size}", baseUrl, method,
            options + (BitwardenAuthMethods.OPTION_BW_PATH to bwPath!!),
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private class Interaction(val password: String, val agree: Boolean = false, val code: () -> String? = { null }) : SignInInteraction {
        val prompts = mutableListOf<String>()
        val confirms = mutableListOf<String>()
        override fun confirm(title: String, message: String, confirmText: String): Boolean = agree.also { confirms += message }
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override fun askPassword(title: String, prompt: String): CharArray = password.toCharArray().also { prompts += prompt }
        override fun askText(title: String, prompt: String): String? = code().also { prompts += prompt }
    }

    private fun scope(path: String) = SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, path)

    private fun values(connection: SecretConnection, path: String) =
        SecretsService.getInstance().client(connection).listSecrets(scope(path)).associate { it.key to it.value.reveal() }

    // ---- Tests ----

    fun `test email and master password, then reads and writes through the CLI`() {
        if (!available()) return
        val account = register()
        val connection = connection(mapOf(BitwardenAuthMethods.OPTION_EMAIL to account.email))
        val service = SecretsService.getInstance()
        assertThat(service.client(connection).signIn(Interaction(account.password))).isEqualTo(account.email)
        assertThat(service.client(connection).listFolders(scope("/")).map { it.path }).contains("/Work")

        // A new secret in a folder is a new login item, then values are added, changed and removed
        service.createSecret(connection, scope("/Work"), "Database", SecretValue("db-pass"), "rotated monthly")
        service.createSecret(connection, scope("/Work/Database"), "API_KEY", SecretValue("k-123"))
        service.createSecret(connection, scope("/Work/Database"), "username", SecretValue("admin"))
        service.updateSecret(connection, scope("/Work/Database"), "password", SecretValue("db-pass-2"))
        service.updateSecret(connection, scope("/Work/Database"), "API_KEY", SecretValue("k-2"), newKey = "API_TOKEN")
        service.createSecret(connection, scope("/Work/Database"), "GONE", SecretValue("x"))
        service.deleteSecrets(connection, scope("/Work/Database"), listOf("GONE"))

        service.invalidate()
        BitwardenNative.forgetMemory(null)
        assertThat(values(connection, "/Work/Database")).containsEntry("password", "db-pass-2").containsEntry("username", "admin")
            .containsEntry("API_TOKEN", "k-2").containsEntry("notes", "rotated monthly").doesNotContainKey("API_KEY").doesNotContainKey("GONE")

        // What the server stored: type 2 values; bw kept the replaced password in the history (once)
        val sync = call("GET", "/api/sync?excludeDomains=true", null, account.token)
        val item = sync.getAsJsonArray("ciphers").map { it.asJsonObject }.single()
        // bw encrypts new items with an item key of their own
        val key = item.get("key")?.takeUnless { it.isJsonNull }?.let { SymmetricKey.of(BitwardenCrypto.decrypt(it.asString, account.userKey)) } ?: account.userKey
        assertThat(BitwardenCrypto.decryptString(item.get("name").asString, key)).isEqualTo("Database")
        assertThat(item.getAsJsonObject("login").get("password").asString).startsWith("2.")
        val history = item.getAsJsonArray("passwordHistory").map { BitwardenCrypto.decryptString(it.asJsonObject.get("password").asString, key) }
        // ... and, as the Bitwarden apps do, hidden fields that were replaced or removed ("name: value")
        assertThat(history).containsExactlyInAnyOrder("db-pass", "API_KEY: k-123", "GONE: x")

        // The session key stays in the password storage, the CLI state in the connection's own directory; sign-out removes both
        assertThat(temp.resolve(connection.id)).isDirectory()
        service.client(connection).signOut()
        assertThat(temp.resolve(connection.id)).doesNotExist()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    fun `test the personal API key, then unlock with the master password`() {
        if (!available()) return
        val account = register()
        val apiKey = call("POST", "/api/accounts/api-key", JsonObject().apply { addProperty("masterPasswordHash", hash(account)) }.toString(), account.token).get("apiKey").asString
        val connection = connection(emptyMap(), BitwardenAuthMethods.CLI_API_KEY)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), "user.${account.userId}")
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), apiKey)
        assertThat(SecretsService.getInstance().client(connection).signIn(Interaction(account.password))).isEqualTo(account.email)
        SecretsService.getInstance().createSecret(connection, scope("/"), "ROOT_SECRET", SecretValue("root-value"))
        assertThat(values(connection, "/ROOT_SECRET")).containsEntry("password", "root-value")
    }

    fun `test two-step login with an authenticator app`() {
        if (!available()) return
        val account = register()
        val setup = call("POST", "/api/two-factor/get-authenticator", JsonObject().apply { addProperty("masterPasswordHash", hash(account)) }.toString(), account.token)
        val secret = setup.getAsJsonObject("authenticator")?.get("key")?.asString ?: setup.get("key").asString
        call(
            "POST", "/api/two-factor/authenticator",
            JsonObject().apply {
                addProperty("key", secret)
                addProperty("token", BitwardenTotp.code(secret))
                setup.get("userVerificationToken")?.let { add("userVerificationToken", it) }
                addProperty("masterPasswordHash", hash(account))
            }.toString(),
            account.token,
        )
        val connection = connection(mapOf(BitwardenAuthMethods.OPTION_EMAIL to account.email))
        // A code may be used once: the next period's (Vaultwarden accepts one period of drift)
        val interaction = Interaction(account.password) { BitwardenTotp.code(secret, System.currentTimeMillis() + 30_000) }
        assertThat(SecretsService.getInstance().client(connection).signIn(interaction)).isEqualTo(account.email)
        assertThat(interaction.prompts.last()).contains("authenticator")
        assertThat(values(connection, "/")).isEmpty()
    }

    fun `test a wrong master password`() {
        if (!available()) return
        val account = register()
        val connection = connection(mapOf(BitwardenAuthMethods.OPTION_EMAIL to account.email))
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(Interaction("not-the-password")) }
            .matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }.hasMessageNotContaining("not-the-password")
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
    }

    private fun iterations(account: Account): Int =
        call("POST", "/identity/accounts/prelogin", """{"email":"${account.email}"}""").get("kdfIterations").asInt

    fun `test an account with weaker password hashing is asked about first, and Cancel leaves it unchanged`() {
        if (!available()) return
        val account = register(BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, 100_000))
        val connection = connection(mapOf(BitwardenAuthMethods.OPTION_EMAIL to account.email))
        val refusing = Interaction(account.password, agree = false)
        assertThatThrownBy { SecretsService.getInstance().client(connection).signIn(refusing) }
            .matches { (it as SecretProviderException).kind == Kind.CANCELLED }
        assertThat(refusing.confirms.single()).contains("100,000 PBKDF2 rounds", "600,000")
        assertThat(refusing.prompts).isEmpty()
        assertThat(iterations(account)).isEqualTo(100_000)

        // With consent, bw raises it while signing in, and the sign-in still ends unlocked
        val agreeing = Interaction(account.password, agree = true)
        assertThat(SecretsService.getInstance().client(connection).signIn(agreeing)).isEqualTo(account.email)
        assertThat(agreeing.confirms).hasSize(1)
        // Vaultwarden keeps the session since 1.38, so the password is asked for once. A server that ends it (BitwardenCliPlatformTest
        // covers that) has the user asked a second time
        assertThat(agreeing.prompts).hasSize(1)
        assertThat(iterations(account)).isEqualTo(600_000)
        assertThat(values(connection, "/")).isEmpty()
    }

    companion object {
        /** Bitwarden's default; bw raises weaker settings of an account it signs in to. */
        private val KDF = BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, 600_000)
    }
}
