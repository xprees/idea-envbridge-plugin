package cz.xprees.secrets

import com.intellij.openapi.util.io.FileUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.cloudflare.CloudflareAuthMethods
import cz.xprees.secrets.cloudflare.CloudflareGrammar
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.WranglerCli
import cz.xprees.secrets.cloudflare.WranglerLogin
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import java.nio.file.Files
import java.nio.file.Path

/**
 * The *Wrangler login* sign-in method of Cloudflare against [FakeWrangler] and [MockCloudflare]: token fetch, the `wrangler login`
 * offer, renewing a refused token, refusing bad output, which binary runs, and that the token stays out of errors, argv and the
 * password storage.
 */
class WranglerLoginPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockCloudflare
    private lateinit var fake: FakeWrangler
    private lateinit var root: Path
    private lateinit var workDir: Path
    private val connections = mutableListOf<SecretConnection>()
    private var now = 1_000_000L

    private val storeScope get() = SecretScope(MockCloudflare.ACCOUNT, CloudflareGrammar.environment("store", MockCloudflare.STORE))

    override fun setUp() {
        super.setUp()
        mock = MockCloudflare()
        mock.oauthTokens += FakeWrangler.TOKEN
        root = FileUtil.createTempDirectory("wrangler-login", null).toPath()
        fake = FakeWrangler(root.resolve("bin"))
        workDir = root.resolve("work")
        WranglerCli.workingDirectoryOverride = workDir
        WranglerCli.baseEnvironment = {
            mapOf(
                "PATH" to "/usr/bin:/bin",
                "CLOUDFLARE_API_TOKEN" to "env-api-token",
                "CF_API_TOKEN" to "env-cf-token",
                "CLOUDFLARE_API_KEY" to "env-key",
                "WRANGLER_OUTPUT_FILE_PATH" to root.resolve("out.ndjson").toString(),
            )
        }
        WranglerLogin.clock = { now }
        WranglerLogin.forgetAll()
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, emptyList()) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            WranglerCli.workingDirectoryOverride = null
            WranglerCli.baseEnvironment = { com.intellij.util.EnvironmentUtil.getEnvironmentMap() }
            WranglerCli.tokenTimeoutMs = 60_000L
            WranglerLogin.clock = System::currentTimeMillis
            WranglerLogin.forgetAll()
            mock.close()
            FileUtil.delete(root)
        } finally {
            super.tearDown()
        }
    }

    private fun connection(path: String? = fake.executable.toString(), accountId: String? = null): SecretConnection {
        val connection = SecretConnection(
            id = "cloudflare-wrangler-${System.nanoTime()}",
            providerId = CloudflareProvider.ID,
            name = "Cloudflare (Wrangler) ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = CloudflareAuthMethods.WRANGLER,
            options = listOfNotNull(
                path?.let { CloudflareAuthMethods.OPTION_WRANGLER_PATH to it },
                accountId?.let { CloudflareAuthMethods.OPTION_ACCOUNT_ID to it },
            ).toMap(),
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    /** Answers the `wrangler login` question with [agree] and counts the questions. */
    private class Interaction(val agree: Boolean = false) : SignInInteraction {
        var asked = 0
        override fun openBrowser(url: String) = error("Wrangler opens the browser itself")
        override fun isCancelled(): Boolean = false
        override fun confirm(title: String, message: String, confirmText: String): Boolean {
            asked++
            return agree
        }
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private fun failure(call: () -> Unit): SecretProviderException = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e
    }

    private fun signedIn(connection: SecretConnection = connection()): SecretConnection {
        client(connection).signIn(Interaction())
        return connection
    }

    fun `test method is offered with a Wrangler path option and no secret`() {
        val method = SecretProvider.byId(CloudflareProvider.ID)!!.authMethods.first { it.id == CloudflareAuthMethods.WRANGLER }
        assertThat(method.secretOptions).isEmpty()
        assertThat(method.options.map { it.key }).containsExactly(CloudflareAuthMethods.OPTION_WRANGLER_PATH, CloudflareAuthMethods.OPTION_ACCOUNT_ID)
        assertThat(method.options.all { !it.required }).isTrue()
        assertThat(method.options.first().validate!!("bin/wrangler")).isNotNull()
        assertThat(method.options.first().validate!!(fake.executable.toString())).isNull()
        assertThat(method.description).contains("wrangler auth token", "wrangler login", "secrets_store:write", "workers_scripts:write", "4.57.0", "Unofficial")
    }

    fun `test sign in fetches the token with fixed arguments in a clean environment and keeps it out of storage`() {
        val connection = connection()
        val account = client(connection).signIn(Interaction())
        assertThat(account).isEqualTo("Wrangler login (2 accounts)")
        assertThat(fake.args()).containsExactly("auth token --json")
        val env = fake.envs().single()
        assertThat(env).contains("api=unset", "cf=unset", "key=unset", "metrics=false", "out=unset", "pwd=${workDir.toRealPath()}")
        assertThat(Files.list(workDir).use { it.count() }).isZero()

        // Only a marker in the password storage; the token only in the Authorization header
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isEqualTo(WranglerLogin.SIGNED_IN)
        assertThat(client(connection).hasCredentials()).isTrue()
        assertThat(mock.requests).isNotEmpty.allSatisfy {
            assertThat(it.authorization).isEqualTo("Bearer ${FakeWrangler.TOKEN}")
            assertThat(it.path + it.query + it.body).doesNotContain(FakeWrangler.TOKEN)
        }
        // The API token check isn't used: OAuth tokens fail it
        assertThat(mock.requests.map { it.path }).doesNotContain("/user/tokens/verify")
    }

    fun `test listings and writes reuse the token in memory`() {
        val connection = signedIn()
        val service = SecretsService.getInstance()
        assertThat(service.projects(connection).map { it.name }).containsExactly("Acme", "Side project")
        assertThat(service.secrets(connection, storeScope).map { it.key }).containsExactly("API_KEY", "DB_PASSWORD")
        service.createSecret(connection, storeScope, "NEW_ONE", SecretValue("v-1"))
        assertThat(mock.storeSecrets.getValue(MockCloudflare.STORE).map { it.name }).contains("NEW_ONE")
        assertThat(fake.tokenCalls()).isEqualTo(1)

        // After a while Wrangler is asked again (it refreshes an expired token itself)
        now += WranglerLogin.TTL_MS + 1
        SecretsService.getInstance().invalidate(connection.id)
        service.projects(connection)
        assertThat(fake.tokenCalls()).isEqualTo(2)
    }

    fun `test account option narrows to that account`() {
        val connection = connection(accountId = MockCloudflare.ACCOUNT)
        assertThat(client(connection).signIn(Interaction())).isEqualTo("Wrangler login (Acme)")
    }

    fun `test not logged in asks before running wrangler login, then retries`() {
        fake.loggedIn = false
        val declined = Interaction(agree = false)
        val refused = failure { client(connection()).signIn(declined) }
        assertThat(refused.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(refused.message).contains("isn't logged in", "wrangler login")
        assertThat(declined.asked).isEqualTo(1)
        assertThat(fake.args()).containsExactly("auth token --json")

        val agreed = Interaction(agree = true)
        val connection = connection()
        assertThat(client(connection).signIn(agreed)).startsWith("Wrangler login")
        assertThat(agreed.asked).isEqualTo(1)
        assertThat(fake.args()).containsExactly("auth token --json", "auth token --json", "login", "auth token --json")
        assertThat(fake.loggedIn).isTrue()
        assertThat(client(connection).hasCredentials()).isTrue()
    }

    fun `test a failed wrangler login is reported with tokens masked`() {
        fake.loggedIn = false
        fake.loginFails = true
        val failed = failure { client(connection()).signIn(Interaction(agree = true)) }
        assertThat(failed.message).contains("Timed out waiting for authorization code").doesNotContain("cfoat_leakedOldToken123")
        assertThat(failed.message).doesNotContain(FakeWrangler.TOKEN)
    }

    fun `test headless sign in never runs wrangler login`() {
        fake.loggedIn = false
        val headless = object : SignInInteraction {
            override fun openBrowser(url: String) = error("no browser")
            override fun isCancelled() = false
        }
        assertThat(failure { client(connection()).signIn(headless) }.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(fake.args()).doesNotContain("login")
    }

    fun `test a refused token is replaced by Wrangler's current one and the request sent again`() {
        val connection = signedIn()
        SecretsService.getInstance().projects(connection)
        assertThat(fake.tokenCalls()).isEqualTo(1)

        // The token expired at Cloudflare; Wrangler refreshes and prints a new one
        mock.oauthTokens.clear()
        mock.oauthTokens += FakeWrangler.NEXT_TOKEN
        fake.token = FakeWrangler.NEXT_TOKEN
        now += WranglerLogin.RENEW_AFTER_MS + 1
        mock.requests.clear()
        val secrets = SecretsService.getInstance().secrets(connection, storeScope)
        assertThat(secrets.map { it.key }).containsExactly("API_KEY", "DB_PASSWORD")
        assertThat(fake.tokenCalls()).isEqualTo(2)
        assertThat(mock.requests.first().authorization).isEqualTo("Bearer ${FakeWrangler.TOKEN}")
        assertThat(mock.requests.last().authorization).isEqualTo("Bearer ${FakeWrangler.NEXT_TOKEN}")

        // A token fetched moments ago that is refused (a missing permission) doesn't run Wrangler again
        mock.noStorePermission += FakeWrangler.NEXT_TOKEN
        SecretsService.getInstance().invalidate(connection.id)
        SecretsService.getInstance().projects(connection)
        assertThat(fake.tokenCalls()).isEqualTo(2)
    }

    fun `test a token Wrangler can't renew fails with sign in required`() {
        val connection = signedIn()
        mock.oauthTokens.clear()
        now += WranglerLogin.RENEW_AFTER_MS + 1
        fake.loggedIn = false
        val failed = failure { client(connection).listProjects() }
        assertThat(failed.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(failed.message).doesNotContain(FakeWrangler.TOKEN)
    }

    fun `test malformed, oversized and foreign output is refused without repeating it`() {
        for (mode in listOf("malformed", "big", "apitoken", "badtoken")) {
            fake.mode = mode
            WranglerLogin.forgetAll()
            val failed = failure { client(connection()).signIn(Interaction()) }
            assertThat(failed.kind).describedAs(mode).isIn(Kind.SERVER, Kind.CONFIGURATION)
            assertThat(failed.message).describedAs(mode).doesNotContain(FakeWrangler.TOKEN, "aaaaaaaaaa")
        }
        assertThat(mock.requests).isEmpty()

        fake.mode = "banner"
        assertThat(client(connection()).signIn(Interaction())).startsWith("Wrangler login")
    }

    fun `test token parsing accepts only an OAuth token in token characters`() {
        assertThat(WranglerCli.parseToken("{\n    \"type\": \"oauth\",\n    \"token\": \"${FakeWrangler.TOKEN}\"\n}\n")).isEqualTo(FakeWrangler.TOKEN)
        assertThat(failure { WranglerCli.parseToken("""{"type":"oauth","token":"short"}""") }.kind).isEqualTo(Kind.SERVER)
        assertThat(failure { WranglerCli.parseToken("""{"type":"oauth","token":"${FakeWrangler.TOKEN}\nX-Header: y"}""") }.kind).isEqualTo(Kind.SERVER)
        assertThat(failure { WranglerCli.parseToken("""{"type":"api_key","key":"k","email":"e"}""") }.message).doesNotContain("\"k\"")
        assertThat(failure { WranglerCli.parseToken("[]") }.kind).isEqualTo(Kind.SERVER)
        assertThat(WranglerCli.summary("✘ [ERROR] bad cfoat_abc123 here")).doesNotContain("cfoat_abc123")
        assertThat(WranglerCli.failure("✘ [ERROR] Not logged in. Please run `wrangler login` to authenticate.", "auth token"))
            .isInstanceOf(WranglerCli.NotLoggedIn::class.java)
        assertThat(WranglerCli.failure("✘ [ERROR] Unknown arguments: auth, token", "auth token").message).contains("4.57.0")
    }

    fun `test the binary comes from the connection, else PATH, never a project's node_modules`() {
        val missing = failure { client(connection(path = root.resolve("nope/wrangler").toString())).signIn(Interaction()) }
        assertThat(missing.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(missing.message).contains("nope/wrangler")
        assertThat(fake.args()).isEmpty()

        // Not configured: found on the shell PATH
        val pathEnvironment = WranglerCli.baseEnvironment
        WranglerCli.baseEnvironment = { pathEnvironment() + ("PATH" to "${fake.dir}:/usr/bin:/bin") }
        assertThat(client(connection(path = null)).signIn(Interaction())).startsWith("Wrangler login")

        // A project's node_modules/.bin on PATH (or a relative entry) is skipped
        val project = root.resolve("project/node_modules/.bin")
        FakeWrangler(project)
        val candidates = WranglerCli.candidates("$project:node_modules/.bin:relative/bin:${fake.dir}")
        assertThat(candidates).doesNotContain(project.resolve("wrangler")).contains(fake.executable)
        assertThat(candidates.none { !it.isAbsolute }).isTrue()
    }

    fun `test sign out forgets the token and only offers wrangler logout`() {
        val connection = signedIn()
        val client = client(connection)
        client.signOut()
        assertThat(client.hasCredentials()).isFalse()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(fake.loggedIn).isTrue()
        assertThat(fake.args()).doesNotContain("logout")

        // Not signed in: nothing runs Wrangler
        val calls = fake.args().size
        assertThat(failure { client(connection).listProjects() }.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(fake.args()).hasSize(calls)

        val offer = client.signOutOffer()!!
        assertThat(offer.actionText).contains("wrangler logout")
        offer.run()
        assertThat(fake.args().last()).isEqualTo("logout")
        assertThat(fake.loggedIn).isFalse()

        // The API token method offers nothing
        val apiToken = connection.copy(id = "cf-api-${System.nanoTime()}", authMethodId = CloudflareAuthMethods.API_TOKEN)
        assertThat(client(apiToken).signOutOffer()).isNull()
    }

    fun `test a Wrangler that hangs times out`() {
        Files.writeString(fake.executable, "#!/bin/sh\nsleep 30\n")
        WranglerCli.tokenTimeoutMs = 500
        val started = System.nanoTime()
        assertThat(failure { client(connection()).signIn(Interaction()) }.message).contains("did not finish in time")
        assertThat(System.nanoTime() - started).isLessThan(10_000_000_000L)
    }
}
