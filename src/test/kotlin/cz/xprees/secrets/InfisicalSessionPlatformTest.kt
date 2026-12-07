package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Infisical sessions: Sign Out that sticks (ENV-12), the browser callback's account (ENV-13), the sign-out race (ENV-22). */
class InfisicalSessionPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private val connections = mutableListOf<SecretConnection>()

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
    }

    override fun tearDown() {
        try {
            mock.secretsGate = null
            connections.forEach { CredentialVault.removeAll(it.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(method: String = InfisicalAuthMethods.MACHINE_IDENTITY): SecretConnection {
        val connection = SecretConnection(
            id = "infisical-${System.nanoTime()}",
            providerId = InfisicalProvider.ID,
            name = "Infisical ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = method,
            options = if (method == InfisicalAuthMethods.MACHINE_IDENTITY) mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to mock.clientId) else emptyMap(),
        )
        if (method == InfisicalAuthMethods.MACHINE_IDENTITY) {
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), mock.clientSecret)
        }
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private open class Interaction : SignInInteraction {
        override fun openBrowser(url: String) {}
        override fun isCancelled(): Boolean = false
    }

    private fun logins() = mock.requests.count { it.path == "/api/v1/auth/universal-auth/login" }

    fun `test after Sign Out a machine identity doesn't sign in again until Sign In, and keeps its secret`() {
        val connection = connection()
        client(connection).signIn(Interaction())
        assertThat(client(connection).listProjects()).isNotEmpty
        client(connection).signOut()

        assertThat(client(connection).hasCredentials()).isFalse()
        val before = logins()
        assertThatThrownBy { client(connection).listProjects() }
            .isInstanceOf(SecretProviderException::class.java)
            .extracting { (it as SecretProviderException).kind }.isEqualTo(Kind.AUTH_REQUIRED)
        assertThatThrownBy { client(connection).listSecrets(SecretScope("p1", "dev")) }.isInstanceOf(SecretProviderException::class.java)
        assertThat(logins()).isEqualTo(before)
        assertThat(CredentialVault.get(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET))).isEqualTo(mock.clientSecret)

        // Sign In needs no retyping and clears the mark
        client(connection).signIn(Interaction())
        assertThat(logins()).isEqualTo(before + 1)
        assertThat(client(connection).hasCredentials()).isTrue()
        assertThat(client(connection).listProjects()).isNotEmpty
    }

    fun `test the browser sign-in shows the account the instance tells, not the callback's email`() {
        val connection = connection(InfisicalAuthMethods.BROWSER)
        val token = mock.issueUserToken("real@example.com")
        val interaction = object : Interaction() {
            override fun openBrowser(url: String) {
                val port = URI(url).rawQuery.substringAfter("callback_port=").substringBefore('&').toInt()
                Thread {
                    post(port, """{"email":"forged@evil.example","JTWToken":"$token","RefreshToken":"r"}""")
                }.apply { isDaemon = true; start() }
            }
        }
        val account = client(connection).signIn(interaction)
        assertThat(account).isEqualTo("real@example.com")
    }

    /** A POST to the loopback callback with the instance's origin, written by hand (Java's clients don't set `Origin`). */
    private fun post(port: Int, body: String) {
        Socket(InetAddress.getLoopbackAddress(), port).use { socket ->
            val bytes = body.toByteArray(StandardCharsets.UTF_8)
            val request = "POST / HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: ${mock.baseUrl}\r\nContent-Type: application/json\r\n" +
                "Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().apply { write(request.toByteArray(StandardCharsets.UTF_8)); write(bytes); flush() }
            socket.getInputStream().readAllBytes()
        }
    }

    fun `test values fetched while the connection is signed out are not cached`() {
        val connection = connection()
        val scope = SecretScope("p1", "dev", "/backend")
        val service = SecretsService.getInstance()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        mock.secretsGate = { request ->
            if (request.query["secretPath"] == "/backend" && entered.count > 0) {
                entered.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
        }
        var fetched: List<String>? = null
        val reader = Thread { fetched = service.secrets(connection, scope).map { it.key } }.apply { start() }
        assertThat(entered.await(10, TimeUnit.SECONDS)).isTrue()
        // Sign Out (or any invalidation) while the read is in flight
        service.invalidate(connection.id)
        release.countDown()
        reader.join(10_000)
        assertThat(fetched).containsExactly("BACKEND_ONLY")

        // the in-flight answer was not cached: the next read asks the server again
        val reads = mock.requests.count { it.path == "/api/v4/secrets" && it.query["secretPath"] == "/backend" }
        service.secrets(connection, scope)
        assertThat(mock.requests.count { it.path == "/api/v4/secrets" && it.query["secretPath"] == "/backend" }).isEqualTo(reads + 1)
        // and an undisturbed read is cached as before
        service.secrets(connection, scope)
        assertThat(mock.requests.count { it.path == "/api/v4/secrets" && it.query["secretPath"] == "/backend" }).isEqualTo(reads + 1)
    }
}
