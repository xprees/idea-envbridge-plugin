package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenClient
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenKdfUpgrade
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy

/**
 * The offered (never forced) KDF upgrade of the native client against [MockBitwarden] with an account at 100,000 PBKDF2
 * rounds: the notice after sign-in and on first use, *Don't ask again*, and the upgrade itself (consent, password check,
 * the same user key re-wrapped and verified, `POST /api/accounts/kdf`, signing in again).
 */
class BitwardenKdfUpgradePlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBitwarden
    private lateinit var item: String
    private val connections = mutableListOf<SecretConnection>()
    private val notices = mutableListOf<Pair<String, Int>>()
    private lateinit var originalNotifier: (SecretConnection, String, BitwardenCrypto.Kdf) -> Unit

    override fun setUp() {
        super.setUp()
        mock = MockBitwarden(kdfIterations = 100_000)
        item = mock.addItem("Database", password = "db-pass", fields = listOf(MockBitwarden.Field("API_KEY", "k-123")))
        originalNotifier = BitwardenKdfUpgrade.notifier
        BitwardenKdfUpgrade.notifier = { connection, account, kdf -> notices += "${connection.id} $account" to kdf.iterations }
        BitwardenKdfUpgrade.forget(null)
    }

    override fun tearDown() {
        try {
            BitwardenKdfUpgrade.notifier = originalNotifier
            BitwardenKdfUpgrade.forget(null)
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.bitwardenKdfNoticeOff = mutableListOf()
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(method: String = BitwardenAuthMethods.PASSWORD): SecretConnection {
        val connection = SecretConnection(
            id = "bw-kdf-${System.nanoTime()}",
            providerId = BitwardenProvider.ID,
            name = "Bitwarden ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = method,
            options = if (method == BitwardenAuthMethods.PASSWORD) mapOf(BitwardenAuthMethods.OPTION_EMAIL to mock.email) else emptyMap(),
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        if (method == BitwardenAuthMethods.API_KEY) {
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), mock.apiClientId)
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), mock.apiClientSecret)
        }
        return connection
    }

    private inner class Interaction(val password: String? = mock.password, val agree: Boolean = true) : SignInInteraction {
        val handedOut = mutableListOf<CharArray>()
        val confirms = mutableListOf<String>()
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override fun askPassword(title: String, prompt: String): CharArray? = password?.toCharArray()?.also { handedOut += it }
        override fun confirm(title: String, message: String, confirmText: String): Boolean = agree.also { confirms += "$title\n$message\n$confirmText" }
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection) as BitwardenClient

    private fun scope() = SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, "/Database")

    private fun values(connection: SecretConnection) = client(connection).listSecrets(scope()).associate { it.key to it.value.reveal() }

    fun `test a native sign-in never changes a weak KDF, it only points it out`() {
        val connection = connection()
        client(connection).signIn(Interaction())
        assertThat(mock.kdfChanges).isEmpty()
        assertThat(mock.kdfIterations).isEqualTo(100_000)
        assertThat(notices).containsExactly("${connection.id} ${mock.email}" to 100_000)
        // The first read in this IDE session doesn't repeat it; the next sign-in does
        assertThat(values(connection)).containsEntry("password", "db-pass")
        assertThat(notices).hasSize(1)
        client(connection).signIn(Interaction())
        assertThat(notices).hasSize(2)
    }

    fun `test the first use in an IDE session points it out once, and Dont ask again silences the connection`() {
        val connection = connection()
        client(connection).signIn(Interaction())
        notices.clear()
        // A new IDE session: the stored session is used without signing in
        BitwardenKdfUpgrade.forget(null)
        BitwardenNative.forgetMemory(null)
        SecretsService.getInstance().invalidate()
        assertThat(values(connection)).containsEntry("API_KEY", "k-123")
        assertThat(notices).hasSize(1)
        BitwardenNative.forgetMemory(null)
        values(connection)
        assertThat(notices).hasSize(1)

        BitwardenKdfUpgrade.turnOff(connection.id)
        assertThat(SecretsAppSettings.getInstance().state.bitwardenKdfNoticeOff).containsExactly(connection.id)
        BitwardenKdfUpgrade.forget(null)
        client(connection).signIn(Interaction())
        BitwardenNative.forgetMemory(null)
        values(connection)
        assertThat(notices).hasSize(1)
        // Only in the settings, never with the secrets
        assertThat(TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!.extra.keys).doesNotContain("kdfNoticeOff")
    }

    fun `test an account at 600,000 rounds is not pointed out`() {
        // What prelogin reports decides (the API key's unlock takes the KDF from the token response, so the mock can say 600,000)
        mock.preloginIterations = 600_000
        client(connection(BitwardenAuthMethods.API_KEY)).signIn(Interaction())
        assertThat(notices).isEmpty()
    }

    fun `test Cancel or a wrong password changes nothing`() {
        val connection = connection()
        client(connection).signIn(Interaction())
        val refusing = Interaction(agree = false)
        assertThatThrownBy { client(connection).upgradeKdf(refusing) }.matches { (it as SecretProviderException).kind == Kind.CANCELLED }
        assertThat(refusing.confirms.single()).contains("Upgrade Bitwarden Password Hashing", "100,000 PBKDF2 rounds", "permanently raises", "600,000 rounds")
            .contains("master password and your vault stay the same", "other devices are logged out", "sign in again with the same password")
        assertThat(refusing.handedOut).isEmpty()

        val wrong = Interaction(password = "not the password")
        assertThatThrownBy { client(connection).upgradeKdf(wrong) }.matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }
            .hasMessageContaining("nothing was changed").hasMessageNotContaining("not the password")
        assertThat(wrong.handedOut.single().all { it == '\u0000' }).isTrue()
        assertThat(mock.kdfChanges).isEmpty()
        assertThat(mock.requests).noneMatch { it.path == "/api/accounts/kdf" }
        // Still signed in as before
        assertThat(values(connection)).containsEntry("password", "db-pass")
    }

    fun `test the upgrade re-wraps the same user key, posts the KDF change and signs in again`() {
        val connection = connection()
        client(connection).signIn(Interaction())
        val oldHash = mock.masterPasswordHash
        val before = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!
        val interaction = Interaction()
        assertThat(client(connection).upgradeKdf(interaction)).isEqualTo(mock.email)

        // The body both servers take: the old hash, the new hash and wrapped key, the same KDF and salt in both parts
        val body = mock.kdfChanges.single()
        assertThat(body.get("masterPasswordHash").asString).isEqualTo(oldHash)
        val auth = body.getAsJsonObject("authenticationData")
        val unlock = body.getAsJsonObject("unlockData")
        assertThat(auth.get("kdf")).isEqualTo(unlock.get("kdf"))
        assertThat(unlock.getAsJsonObject("kdf").get("kdfType").asInt).isEqualTo(0)
        assertThat(unlock.getAsJsonObject("kdf").get("iterations").asInt).isEqualTo(600_000)
        assertThat(auth.get("salt").asString).isEqualTo(mock.email.lowercase())
        val newMasterKey = BitwardenCrypto.masterKey(mock.password.toCharArray(), mock.email, BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, 600_000))
        assertThat(auth.get("masterPasswordAuthenticationHash").asString).isEqualTo(BitwardenCrypto.masterPasswordHash(newMasterKey, mock.password.toCharArray()))
        // The SAME user key, wrapped with the new stretched master key (type 2)
        val wrapped = unlock.get("masterKeyWrappedUserKey").asString
        assertThat(wrapped).startsWith("2.")
        assertThat(BitwardenCrypto.decryptUserKey(wrapped, newMasterKey).bytes()).isEqualTo(mock.userKey.bytes())
        // Never the password itself
        assertThat(body.toString()).doesNotContain(mock.password)

        // Asked once, the password once (reused for signing in again) and wiped
        assertThat(interaction.confirms).hasSize(1)
        assertThat(interaction.handedOut).hasSize(1)
        assertThat(interaction.handedOut.single().all { it == '\u0000' }).isTrue()
        // A new session (the old one ended with the change), the vault readable and unchanged
        val after = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!
        assertThat(after.accessToken).isNotEqualTo(before.accessToken)
        assertThat(after.extra[BitwardenNative.EXTRA_USER_KEY]).isEqualTo(before.extra[BitwardenNative.EXTRA_USER_KEY])
        assertThat(mock.tokenRequests("password").last().form["password"]).isEqualTo(mock.masterPasswordHash)
        assertThat(values(connection)).containsEntry("password", "db-pass").containsEntry("API_KEY", "k-123")
        assertThat(mock.kdfIterations).isEqualTo(600_000)
        // No more notice, and nothing left to upgrade
        notices.clear()
        client(connection).signIn(Interaction())
        assertThat(notices).isEmpty()
        assertThatThrownBy { client(connection).upgradeKdf(Interaction()) }.hasMessageContaining("nothing to upgrade")
    }

    fun `test with the API key the upgrade unlocks again with the same password`() {
        val connection = connection(BitwardenAuthMethods.API_KEY)
        client(connection).signIn(Interaction())
        val interaction = Interaction()
        client(connection).upgradeKdf(interaction)
        assertThat(mock.kdfIterations).isEqualTo(600_000)
        assertThat(interaction.handedOut).hasSize(1)
        assertThat(values(connection)).containsEntry("password", "db-pass")
    }
}
