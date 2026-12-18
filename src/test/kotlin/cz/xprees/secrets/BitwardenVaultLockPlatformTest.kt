package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenKdfUpgrade
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.BitwardenVaultLock
import cz.xprees.secrets.bitwarden.BitwardenVaultLock.Policy
import cz.xprees.secrets.bitwarden.BitwardenVaultMemory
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
 * The opt-in vault lock of the native Bitwarden client (*Lock the vault*: `never`, `restart`, idle minutes) against
 * [MockBitwarden]: the user key out of the password storage, the idle deadline (on use and by the timer's sweep), unlocking with
 * the master password only, Sign Out, switching the option, and `never` as before. Time is moved on with an injected clock.
 */
class BitwardenVaultLockPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBitwarden
    private val connections = mutableListOf<SecretConnection>()
    private val defaultNotifier = BitwardenKdfUpgrade.notifier
    private val defaultClock = BitwardenVaultLock.clock
    private var now = 1_800_000_000_000L

    override fun setUp() {
        super.setUp()
        BitwardenKdfUpgrade.notifier = { _, _, _ -> }
        BitwardenVaultLock.clock = { now }
        mock = MockBitwarden()
        mock.addItem("Database", password = "db-pass", fields = listOf(MockBitwarden.Field("API_KEY", "k-123")))
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BitwardenAuthMethods.OPTION_CLIENT_ID, BitwardenAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            BitwardenVaultLock.clock = defaultClock
            BitwardenKdfUpgrade.notifier = defaultNotifier
            BitwardenKdfUpgrade.forget(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(lock: String?, method: String = BitwardenAuthMethods.PASSWORD): SecretConnection {
        val options = buildMap {
            if (method == BitwardenAuthMethods.PASSWORD) put(BitwardenAuthMethods.OPTION_EMAIL, mock.email)
            lock?.let { put(BitwardenAuthMethods.OPTION_LOCK, it) }
        }
        val connection = SecretConnection(
            id = "bw-lock-${System.nanoTime()}",
            providerId = BitwardenProvider.ID,
            name = "Vault ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = method,
            options = options,
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        if (method == BitwardenAuthMethods.API_KEY) {
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_ID), mock.apiClientId)
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BitwardenAuthMethods.OPTION_CLIENT_SECRET), mock.apiClientSecret)
        }
        return connection
    }

    /** The same connection with another *Lock the vault* value, as the connection dialog saves it (the session stays). */
    private fun withLock(connection: SecretConnection, lock: String?): SecretConnection {
        val changed = connection.copy(options = connection.options - BitwardenAuthMethods.OPTION_LOCK + listOfNotNull(lock?.let { BitwardenAuthMethods.OPTION_LOCK to it }))
        connections.replaceAll { if (it.id == connection.id) changed else it }
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return changed
    }

    private inner class Interaction(val code: (String) -> String? = { null }) : SignInInteraction {
        val passwords = mutableListOf<String>()
        val codes = mutableListOf<String>()
        val handedOut = mutableListOf<CharArray>()
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override fun askPassword(title: String, prompt: String): CharArray? {
            passwords += prompt
            return mock.password.toCharArray().also { handedOut += it }
        }
        override fun askText(title: String, prompt: String): String? {
            codes += prompt
            return code(prompt)
        }
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private fun values(connection: SecretConnection) =
        client(connection).listSecrets(SecretScope(BitwardenProvider.PROJECT, BitwardenProvider.ENVIRONMENT, "/Database")).associate { it.key to it.value.reveal() }

    private fun stored(connection: SecretConnection): TokenSet = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!

    /** What an IDE restart leaves: the stored session, nothing in memory. */
    private fun restart() {
        BitwardenNative.forgetMemory(null)
        SecretsService.getInstance().invalidate()
    }

    private fun minutes(n: Int) {
        now += n * 60_000L
    }

    private fun assertLocked(connection: SecretConnection) {
        assertThatThrownBy { values(connection) }
            .isInstanceOf(SecretProviderException::class.java)
            .matches { (it as SecretProviderException).kind == Kind.AUTH_REQUIRED }
            .hasMessage("The Bitwarden vault (${connection.name}) is locked; sign in to unlock it")
    }

    fun `test never keeps the user key with the session, as before`() {
        val connection = connection(lock = null)
        client(connection).signIn(Interaction())
        assertThat(BitwardenCrypto.unb64(stored(connection).extra.getValue(BitwardenNative.EXTRA_USER_KEY))).isEqualTo(mock.userKey.bytes())
        assertThat(BitwardenVaultLock.isUnlocked(connection.id)).isFalse()
        // Restarting doesn't ask again, however long it was idle
        restart()
        minutes(10_000)
        assertThat(values(connection)).containsEntry("password", "db-pass")
        BitwardenVaultLock.lockIdle()
        assertThat(values(connection)).containsEntry("API_KEY", "k-123")
        // "never" written out is the same
        val explicit = connection(lock = "never")
        client(explicit).signIn(Interaction())
        assertThat(stored(explicit).extra).containsKey(BitwardenNative.EXTRA_USER_KEY)
    }

    fun `test with the lock on the stored session has no user key, and a restart locks the vault`() {
        val connection = connection(lock = "restart")
        client(connection).signIn(Interaction())
        val session = stored(connection)
        assertThat(session.extra).doesNotContainKey(BitwardenNative.EXTRA_USER_KEY)
            .containsEntry(BitwardenNative.EXTRA_USER_ID, mock.userId).containsEntry(BitwardenNative.EXTRA_EMAIL, mock.email)
        assertThat(session.refreshToken).isNotNull()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).doesNotContain(BitwardenCrypto.b64(mock.userKey.bytes()))
        assertThat(values(connection)).containsEntry("password", "db-pass")
        // "restart" never times out
        minutes(10_000)
        BitwardenVaultLock.lockIdle()
        assertThat(values(connection)).containsEntry("password", "db-pass")

        restart()
        assertThat(client(connection).hasCredentials()).isTrue()
        assertLocked(connection)
    }

    fun `test after the idle time the key is wiped and reads fail as locked`() {
        val connection = connection(lock = "5")
        client(connection).signIn(Interaction())
        assertThat(values(connection)).containsEntry("password", "db-pass")
        val key = BitwardenVaultLock.key(connection.id, null, Policy.Idle(5))!!
        // Every use moves the deadline on
        minutes(4)
        SecretsService.getInstance().invalidate()
        assertThat(values(connection)).containsEntry("password", "db-pass")
        minutes(4)
        assertThat(values(connection)).containsEntry("API_KEY", "k-123")
        // Idle for 5 minutes: the next use finds the deadline passed (no timer tick needed) and locks
        minutes(5)
        assertLocked(connection)
        assertThat(BitwardenVaultLock.isUnlocked(connection.id)).isFalse()
        assertThat(key.enc.all { it == 0.toByte() } && key.mac.all { it == 0.toByte() }).isTrue()
        assertThat(BitwardenVaultMemory.get(connection.id)).isNull()
        // Still not in the storage either
        assertThat(stored(connection).extra).doesNotContainKey(BitwardenNative.EXTRA_USER_KEY)
    }

    fun `test the timer's sweep locks an idle vault and forgets its decrypted vault`() {
        val connection = connection(lock = "15")
        val other = connection(lock = "60")
        client(connection).signIn(Interaction())
        client(other).signIn(Interaction())
        values(connection)
        values(other)
        assertThat(BitwardenVaultMemory.get(connection.id)).isNotNull()
        minutes(14)
        BitwardenVaultLock.lockIdle()
        assertThat(BitwardenVaultLock.isUnlocked(connection.id)).isTrue()
        minutes(1)
        BitwardenVaultLock.lockIdle()
        assertThat(BitwardenVaultLock.isUnlocked(connection.id)).isFalse()
        assertThat(BitwardenVaultMemory.get(connection.id)).isNull()
        // The other connection's own idle time hasn't passed
        assertThat(BitwardenVaultLock.isUnlocked(other.id)).isTrue()
        assertThat(BitwardenVaultMemory.get(other.id)).isNotNull()
        assertLocked(connection)
    }

    fun `test signing in while locked asks only for the master password and unlocks`() {
        mock.twoFactor += 0
        val connection = connection(lock = "15")
        client(connection).signIn(Interaction { BitwardenTotp.code(mock.totpSecret) })
        val tokensBefore = mock.requests.count { it.path == "/identity/connect/token" }
        val accessBefore = stored(connection).accessToken
        minutes(20)
        assertLocked(connection)

        val unlock = Interaction { error("no code may be asked for when unlocking") }
        assertThat(client(connection).signIn(unlock)).isEqualTo(mock.email)
        assertThat(unlock.passwords).hasSize(1)
        assertThat(unlock.codes).isEmpty()
        assertThat(unlock.handedOut.single().all { it == '\u0000' }).isTrue()
        // No sign-in, no new token: the stored session is used as it is
        assertThat(mock.requests.count { it.path == "/identity/connect/token" }).isEqualTo(tokensBefore)
        assertThat(stored(connection).accessToken).isEqualTo(accessBefore)
        assertThat(stored(connection).extra).doesNotContainKey(BitwardenNative.EXTRA_USER_KEY)
        assertThat(values(connection)).containsEntry("password", "db-pass").containsEntry("API_KEY", "k-123")
    }

    fun `test after a restart the API key method unlocks with the master password only`() {
        val connection = connection(lock = "restart", method = BitwardenAuthMethods.API_KEY)
        client(connection).signIn(Interaction())
        val grants = mock.tokenRequests("client_credentials").size
        restart()
        assertLocked(connection)
        val unlock = Interaction()
        client(connection).signIn(unlock)
        assertThat(unlock.passwords).hasSize(1)
        assertThat(mock.tokenRequests("client_credentials")).hasSize(grants)
        assertThat(values(connection)).containsEntry("password", "db-pass")
    }

    fun `test a wrong master password while unlocking is asked again`() {
        val connection = connection(lock = "restart")
        client(connection).signIn(Interaction())
        restart()
        var answers = listOf("wrong", mock.password)
        val interaction = object : SignInInteraction {
            val prompts = mutableListOf<String>()
            override fun openBrowser(url: String) {}
            override fun isCancelled() = false
            override fun askPassword(title: String, prompt: String): CharArray? {
                prompts += prompt
                return answers.first().toCharArray().also { answers = answers.drop(1) }
            }
        }
        client(connection).signIn(interaction)
        assertThat(interaction.prompts).hasSize(2)
        assertThat(interaction.prompts[1]).startsWith("The master password was wrong.")
        assertThat(values(connection)).containsEntry("password", "db-pass")
    }

    fun `test when the stored tokens no longer work, signing in while locked signs in fully`() {
        val connection = connection(lock = "restart")
        client(connection).signIn(Interaction())
        val logins = mock.tokenRequests("password").size
        restart()
        mock.revokeAccessTokens()
        mock.refreshTokens.clear()
        client(connection).signIn(Interaction())
        assertThat(mock.tokenRequests("password")).hasSize(logins + 1)
        assertThat(stored(connection).extra).doesNotContainKey(BitwardenNative.EXTRA_USER_KEY)
        assertThat(values(connection)).containsEntry("password", "db-pass")
    }

    fun `test Sign Out wipes the key in memory`() {
        val connection = connection(lock = "15")
        client(connection).signIn(Interaction())
        values(connection)
        val key = BitwardenVaultLock.key(connection.id, null, Policy.Idle(15))!!
        client(connection).signOut()
        assertThat(BitwardenVaultLock.isUnlocked(connection.id)).isFalse()
        assertThat(key.enc.all { it == 0.toByte() }).isTrue()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThatThrownBy { values(connection) }.hasMessageContaining("Not signed in")
    }

    fun `test turning the lock on takes the key out of a stored session without a restart`() {
        val plain = connection(lock = null)
        client(plain).signIn(Interaction())
        values(plain)
        assertThat(stored(plain).extra).containsKey(BitwardenNative.EXTRA_USER_KEY)

        val locking = withLock(plain, "5")
        // The next use rewrites the session without the key; the vault stays unlocked until the lock applies
        assertThat(values(locking)).containsEntry("password", "db-pass")
        assertThat(stored(locking).extra).doesNotContainKey(BitwardenNative.EXTRA_USER_KEY).containsKey(BitwardenNative.EXTRA_USER_ID)
        assertThat(BitwardenVaultLock.isUnlocked(locking.id)).isTrue()
        minutes(6)
        assertLocked(locking)
        client(locking).signIn(Interaction())
        assertThat(values(locking)).containsEntry("API_KEY", "k-123")

        // And back to never: the key in memory is stored again
        val again = withLock(locking, "never")
        assertThat(values(again)).containsEntry("password", "db-pass")
        assertThat(BitwardenCrypto.unb64(stored(again).extra.getValue(BitwardenNative.EXTRA_USER_KEY))).isEqualTo(mock.userKey.bytes())
        assertThat(BitwardenVaultLock.isUnlocked(again.id)).isFalse()
        restart()
        assertThat(values(again)).containsEntry("password", "db-pass")
    }

    fun `test the option is offered for the native methods only, with its values checked`() {
        val methods = BitwardenProvider().authMethods
        val native = setOf(BitwardenAuthMethods.PASSWORD, BitwardenAuthMethods.API_KEY, BitwardenAuthMethods.SSO)
        for (method in methods) {
            val option = method.options.firstOrNull { it.key == BitwardenAuthMethods.OPTION_LOCK }
            if (method.id in native) {
                assertThat(option).describedAs(method.id).isNotNull()
                assertThat(option!!.required).isFalse()
                assertThat(option.keepsSession).isTrue()
                assertThat(option.label).isEqualTo("Lock the vault:")
            } else {
                assertThat(option).describedAs(method.id).isNull()
            }
        }
        // One instance, so its value survives switching between the native methods
        assertThat(methods.filter { it.id in native }.map { m -> m.options.first { it.key == BitwardenAuthMethods.OPTION_LOCK } }.distinct()).hasSize(1)

        assertThat(BitwardenVaultLock.parse(null)).isEqualTo(Policy.Never)
        assertThat(BitwardenVaultLock.parse(" ")).isEqualTo(Policy.Never)
        assertThat(BitwardenVaultLock.parse("Never")).isEqualTo(Policy.Never)
        assertThat(BitwardenVaultLock.parse("restart")).isEqualTo(Policy.Restart)
        assertThat(BitwardenVaultLock.parse("15")).isEqualTo(Policy.Idle(15))
        // Anything unreadable locks rather than staying unlocked
        assertThat(BitwardenVaultLock.parse("soon")).isEqualTo(Policy.Restart)
        assertThat(BitwardenVaultLock.parse("0")).isEqualTo(Policy.Restart)
        assertThat(BitwardenVaultLock.validate("never")).isNull()
        assertThat(BitwardenVaultLock.validate("RESTART")).isNull()
        assertThat(BitwardenVaultLock.validate("60")).isNull()
        assertThat(BitwardenVaultLock.validate("0")).isNotNull()
        assertThat(BitwardenVaultLock.validate("1441")).isNotNull()
        assertThat(BitwardenVaultLock.validate("soon")).contains("never", "restart", "1440")
    }
}
