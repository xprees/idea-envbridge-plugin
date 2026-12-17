package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bws.BwsAuthMethods
import cz.xprees.secrets.bws.BwsClient
import cz.xprees.secrets.bws.BwsMemory
import cz.xprees.secrets.bws.BwsProvider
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
import java.time.Instant

class BwsPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBws
    private val connections = mutableListOf<SecretConnection>()

    private val backend = SecretScope(MockBws.BACKEND, BwsProvider.ENVIRONMENT)
    private val web = SecretScope(MockBws.WEB, BwsProvider.ENVIRONMENT)

    override fun setUp() {
        super.setUp()
        mock = MockBws()
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BwsAuthMethods.OPTION_ACCESS_TOKEN)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null; useProjectFile = true; restrictToBoundProject = true }
            SecretsService.getInstance().invalidate()
            BwsMemory.forget(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(token: String? = MockBws.SDK_TOKEN, options: Map<String, String> = emptyMap()): SecretConnection {
        val connection = SecretConnection(
            id = "bws-${System.nanoTime()}",
            providerId = BwsProvider.ID,
            name = "Secrets ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = BwsAuthMethods.ACCESS_TOKEN,
            options = options,
        )
        token?.let { CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BwsAuthMethods.OPTION_ACCESS_TOKEN), it) }
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private object NoInteraction : SignInInteraction {
        override fun openBrowser(url: String) = error("no browser")
        override fun isCancelled(): Boolean = false
        override fun status(text: String) {}
    }

    private fun kind(call: () -> Unit): Kind = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e.kind
    }

    private fun values(connection: SecretConnection, scope: SecretScope) =
        client(connection).listSecrets(scope, fresh = true).associate { it.key to it.value.reveal() }

    fun `test provider is registered with its own scheme, the clouds and one environment per project`() {
        val provider = SecretProvider.byScheme("bws")
        assertThat(provider).isInstanceOf(BwsProvider::class.java)
        assertThat(SecretProvider.byScheme("bw")).isNotSameAs(provider)
        assertThat(provider!!.supportsWrites).isTrue()
        assertThat(provider.switchesEnvironments).isFalse()
        assertThat(provider.instancePresets.map { it.second }).containsExactly("https://vault.bitwarden.com", "https://vault.bitwarden.eu")
        assertThat(provider.authMethods.single().secretOptions.single().key).isEqualTo(BwsAuthMethods.OPTION_ACCESS_TOKEN)
        assertThat(provider.authMethods.single().description).contains("password storage").contains("Sign Out")
        assertThat(provider.authMethods.single().secretOptions.single().validate!!("not a token")).isNotNull()
        assertThat(SecretReference.parse("bws://Backend/KEY", listOf("bws"))!!.projectId).isEqualTo("Backend")
        val folders = "bws://a/b/c"
        assertThatThrownBy { SecretReference.parse(folders, listOf(provider.referenceScheme)) }.hasMessageContaining("no folders")
        // US and EU clouds have their own identity and API hosts; options override a self-hosted layout
        val cloud = SecretConnection("c", BwsProvider.ID, "c", "https://vault.bitwarden.eu", BwsAuthMethods.ACCESS_TOKEN)
        assertThat(BwsAuthMethods.urls(cloud).api).isEqualTo("https://api.bitwarden.eu")
        assertThat(BwsAuthMethods.urls(cloud).identity).isEqualTo("https://identity.bitwarden.eu")
        val custom = cloud.copy(baseUrl = "https://bw.example.com", options = mapOf(BwsAuthMethods.OPTION_API_URL to "https://api.example.com/"))
        assertThat(BwsAuthMethods.urls(custom).api).isEqualTo("https://api.example.com")
        assertThat(BwsAuthMethods.urls(custom).identity).isEqualTo("https://bw.example.com/identity")
    }

    // ENV-10: the identity / API URL options follow the base URL's rule (https, http only for loopback), also when used
    fun `test identity and API URL options refuse plain http to other hosts`() {
        val option = SecretProvider.byScheme("bws")!!.authMethods.single().options
        for (opt in option) {
            assertThat(opt.validate!!("http://bw.example.com")).isNotNull()
            assertThat(opt.validate!!("http://192.168.1.5/api")).isNotNull()
            assertThat(opt.validate!!("ftp://bw.example.com")).isNotNull()
            assertThat(opt.validate!!("https://bw.example.com/api")).isNull()
            assertThat(opt.validate!!("http://localhost:8080/api")).isNull()
            assertThat(opt.validate!!("http://127.0.0.1:8080/identity")).isNull()
            assertThat(opt.validate!!("")).isNull()
        }
        // an option saved before the rule: nothing is sent, not even the sign-in with the access token
        val connection = connection(options = mapOf(BwsAuthMethods.OPTION_IDENTITY_URL to "http://bw.example.com/identity"))
        assertThatThrownBy { client(connection).signIn(NoInteraction) }
            .isInstanceOf(SecretProviderException::class.java)
            .hasMessageContaining("https://")
        assertThat(mock.requests).isEmpty()
    }

    fun `test the SDK's access token signs in, and projects and secrets decrypt`() {
        val connection = connection()
        val account = client(connection).signIn(NoInteraction)
        assertThat(account).contains("ec2c1d46").doesNotContain("C2Igxj")
        val login = mock.requests.single { it.path == "/identity/connect/token" }
        assertThat(login.body).contains("grant_type=client_credentials").contains("scope=api.secrets").contains("client_id=ec2c1d46-6a4b-4751-a310-af9601317f2d")
        // The access token's key never leaves the IDE
        assertThat(mock.requests.joinToString { it.body + it.query + it.path }).doesNotContain("X8vbvA0b")

        // The session holds the token and the organization's key, not the access token
        val session = TokenSet.fromJson(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!)!!
        assertThat(session.extra[BwsClient.EXTRA_ORGANIZATION]).isEqualTo(MockBws.ORGANIZATION)
        assertThat(session.toJson()).doesNotContain("C2IgxjjLF7qSshsbwe8JGcbM075YXw")
        assertThat(SecretsAppSettings.getInstance().connectionsOf(BwsProvider.ID).single().options.values.joinToString()).doesNotContain("C2Igxj")

        val projects = client(connection).listProjects()
        assertThat(projects.map { it.name }).containsExactly("Backend", "Web", "(no project)")
        assertThat(projects.first().environments.map { it.slug }).containsExactly(BwsProvider.ENVIRONMENT)
        assertThat(values(connection, backend)).containsExactly(entry("DB_PASSWORD", "backend-pass"), entry("DB_HOST", "db.internal"))
        assertThat(client(connection).listSecrets(backend, fresh = true).first { it.key == "DB_PASSWORD" }.let { it.comment to it.id })
            .isEqualTo("rotated monthly" to MockBws.BACKEND_DB_PASSWORD)
        // The SDK's own encrypted secret, in no project
        val sdk = client(connection).listSecrets(SecretScope(BwsProvider.NO_PROJECT, BwsProvider.ENVIRONMENT), fresh = true).single()
        assertThat(listOf(sdk.key, sdk.value.reveal(), sdk.comment)).containsOnly("TEST")
        assertThat(client(connection).listFolders(backend)).isEmpty()
        assertThat(client(connection).listSecrets(backend.copy(path = "/sub"), fresh = true)).isEmpty()
    }

    private fun entry(k: String, v: String) = org.assertj.core.api.Assertions.entry(k, v)

    fun `test projects are named by ID, name, or name ignoring case`() {
        val connection = connection()
        assertThat(values(connection, backend.copy(projectId = "Backend"))).containsKey("DB_PASSWORD")
        assertThat(values(connection, backend.copy(projectId = "backend"))).containsKey("DB_PASSWORD")
        assertThat(values(connection, backend.copy(projectId = MockBws.BACKEND.uppercase()))).containsKey("DB_PASSWORD")
        assertThat(kind { values(connection, backend.copy(projectId = "Nope")) }).isEqualTo(Kind.NOT_FOUND)
        mock.projects["0b7e1c5a-0000-4000-8000-000000000003"] = "BACKEND"
        mock.changed()
        BwsMemory.forget(connection.id)
        // Exact first, then ignoring case only when that names one
        assertThat(values(connection, backend.copy(projectId = "Backend"))).containsKey("DB_PASSWORD")
        assertThatThrownBy { values(connection, backend.copy(projectId = "backend")) }.hasMessageContaining("several")
    }

    fun `test a generated access token signs in through its own derived key`() {
        val connection = connection(mock.newToken())
        assertThat(values(connection, web)).containsEntry("PUBLIC_URL", "https://example.com")
    }

    fun `test missing, refused and malformed access tokens ask to sign in, and sign out forgets everything`() {
        assertThat(kind { client(connection(token = null)).listProjects() }).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(client(connection(token = null)).hasCredentials()).isFalse()
        val revoked = MockBws.SDK_TOKEN.replace("C2IgxjjLF7qSshsbwe8JGcbM075YXw", "wrong")
        assertThatThrownBy { client(connection(revoked)).listProjects() }.isInstanceOf(SecretProviderException::class.java)
            .satisfies({ assertThat((it as SecretProviderException).kind).isEqualTo(Kind.AUTH_REQUIRED) })
            .satisfies({ assertThat(it.message).doesNotContain("wrong") })
        assertThat(kind { client(connection("0.abc")).listProjects() }).isEqualTo(Kind.CONFIGURATION)

        val connection = connection()
        client(connection).listProjects()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNotNull()
        client(connection).signOut()
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(CredentialVault.get(connection.id, CredentialVault.secretOptionSlot(BwsAuthMethods.OPTION_ACCESS_TOKEN))).isNull()
        assertThat(client(connection).hasCredentials()).isFalse()
    }

    fun `test an expired or refused session signs in again with the access token`() {
        val connection = connection()
        values(connection, backend)
        assertThat(mock.logins.get()).isEqualTo(1)
        // The server forgets the token: a 401 signs in again once
        mock.expireTokens()
        BwsMemory.forget(connection.id)
        assertThat(values(connection, backend)).containsKey("DB_PASSWORD")
        assertThat(mock.logins.get()).isEqualTo(2)
        // A session that expired signs in before the request
        mock.expiresIn = 30
        client(connection).signIn(NoInteraction)
        assertThat(mock.logins.get()).isEqualTo(3)
        BwsMemory.forget(connection.id)
        values(connection, backend)
        assertThat(mock.logins.get()).isEqualTo(4)
        assertThat(mock.requests.count { it.authorization == null && it.path.startsWith("/api") }).isZero()
    }

    fun `test syncs are reused, and an unchanged organization isn't read again`() {
        val connection = connection()
        values(connection, backend)
        values(connection, web)
        assertThat(mock.requests.count { it.path.endsWith("/secrets/sync") }).isEqualTo(1)
        // Past the reuse window, a fresh read asks for changes since the last sync
        val entry = BwsMemory.get(connection.id)!!
        BwsMemory.put(connection.id, BwsMemory.Entry(entry.state, entry.syncedAt, checkedAt = 0))
        assertThat(values(connection, backend)).containsKey("DB_PASSWORD")
        val since = mock.requests.last { it.path.endsWith("/secrets/sync") }
        assertThat(since.query).startsWith("lastSyncedDate=")
        assertThat(mock.requests.count { it.path.endsWith("/projects") }).isEqualTo(1)
        // A change is read in full
        mock.secret(MockBws.BACKEND, "DB_HOST")!!.value = "db2.internal"
        mock.changed()
        BwsMemory.put(connection.id, BwsMemory.Entry(BwsMemory.get(connection.id)!!.state, Instant.EPOCH.plusSeconds(1), checkedAt = 0))
        assertThat(values(connection, backend)).containsEntry("DB_HOST", "db2.internal")
    }

    fun `test create, update with note, rename and delete encrypt as type 2`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        service.createSecret(connection, backend, "API_KEY", SecretValue("k-1"), "for the API")
        val created = mock.secret(MockBws.BACKEND, "API_KEY")!!
        assertThat(listOf(created.value, created.note)).containsExactly("k-1", "for the API")
        val body = mock.requests.last { it.method == "POST" && it.path.endsWith("/secrets") }.body
        assertThat(body).doesNotContain("k-1").doesNotContain("API_KEY").contains("\"key\":\"2.")
        assertThat(body).contains(MockBws.BACKEND)

        service.updateSecret(connection, backend, "API_KEY", SecretValue("k-2"), comment = null)
        assertThat(created.value).isEqualTo("k-2")
        assertThat(created.note).isEqualTo("for the API")
        assertThat(mock.requests.last { it.method == "PUT" }.body).contains("\"valueChanged\":true")

        client(connection).updateSecret(backend, "API_KEY", SecretValue("k-2"), "new note", "API_TOKEN")
        assertThat(created.key).isEqualTo("API_TOKEN")
        assertThat(created.note).isEqualTo("new note")
        assertThat(mock.requests.last { it.method == "PUT" }.body).contains("\"valueChanged\":false")

        // Taken keys, empty values, and secrets without a project are refused before any request
        val writes = mock.requests.count { it.method != "GET" }
        assertThat(kind { client(connection).createSecret(backend, "DB_HOST", SecretValue("x"), "") }).isEqualTo(Kind.CONFIGURATION)
        assertThat(kind { client(connection).createSecret(backend, "EMPTY", SecretValue(""), "") }).isEqualTo(Kind.CONFIGURATION)
        assertThat(kind { client(connection).createSecret(SecretScope(BwsProvider.NO_PROJECT, BwsProvider.ENVIRONMENT), "X", SecretValue("x"), "") }).isEqualTo(Kind.CONFIGURATION)
        assertThat(kind { client(connection).updateSecret(backend, "API_TOKEN", SecretValue("x"), null, "DB_HOST") }).isEqualTo(Kind.CONFIGURATION)
        assertThat(kind { client(connection).updateSecret(backend, "MISSING", SecretValue("x"), null, null) }).isEqualTo(Kind.NOT_FOUND)
        assertThat(mock.requests.count { it.method != "GET" }).isEqualTo(writes)

        assertThat(service.deleteSecrets(connection, backend, listOf("API_TOKEN")).getValue("API_TOKEN").isSuccess).isTrue()
        assertThat(mock.secret(MockBws.BACKEND, "API_TOKEN")).isNull()
        assertThat(mock.requests.last { it.method == "POST" }.body).isEqualTo("[\"${created.id}\"]")
        assertThat(values(connection, backend)).doesNotContainKey("API_TOKEN")
    }

    fun `test a project the machine account may only read refuses writes`() {
        val connection = connection()
        mock.writable = setOf(MockBws.WEB)
        assertThat(kind { client(connection).createSecret(backend, "X", SecretValue("x"), "") }).isNotNull()
        assertThatThrownBy { client(connection).deleteSecret(backend, "DB_HOST") }.hasMessageContaining("access denied")
        assertThat(mock.secret(MockBws.BACKEND, "DB_HOST")).isNotNull()
    }

    fun `test moving changes the project and keeps the secret, overwriting only when asked`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        val entries = service.secrets(connection, backend, fresh = true).filter { it.key == "DB_PASSWORD" }
        val result = service.moveSecrets(connection, backend, entries, web, overwrite = false)
        assertThat(result.moved).containsExactly("DB_PASSWORD")
        val moved = mock.secrets.single { it.id == MockBws.BACKEND_DB_PASSWORD }
        assertThat(moved.projectId).isEqualTo(MockBws.WEB)
        assertThat(listOf(moved.value, moved.note)).containsExactly("backend-pass", "rotated monthly")

        // A key that exists at the destination needs overwrite, which replaces it
        mock.secrets += MockBws.Secret("aaaaaaaa-0000-4000-8000-000000000009", "DB_PASSWORD", "other", "", MockBws.BACKEND, "2024-02-01T00:00:00Z")
        mock.changed()
        BwsMemory.forget(connection.id)
        val again = service.secrets(connection, backend, fresh = true).filter { it.key == "DB_PASSWORD" }
        assertThatThrownBy { service.moveSecrets(connection, backend, again, web, overwrite = false) }.hasMessageContaining("already has")
        service.moveSecrets(connection, backend, again, web, overwrite = true)
        assertThat(mock.secrets.filter { it.key == "DB_PASSWORD" }.map { it.id to it.projectId }).containsExactly("aaaaaaaa-0000-4000-8000-000000000009" to MockBws.WEB)
    }

    fun `test duplicate keys read the oldest, note it, and refuse writes naming the secrets`() {
        val connection = connection()
        mock.secrets += MockBws.Secret("dddddddd-0000-4000-8000-000000000001", "DB_HOST", "newer", "", MockBws.BACKEND, "2025-01-01T00:00:00Z")
        mock.changed()
        assertThat(values(connection, backend)).containsEntry("DB_HOST", "db.internal")
        assertThat(SecretProvider.byId(BwsProvider.ID)!!.listingNote(connection)).contains("DB_HOST").contains("Backend")
        assertThatThrownBy { client(connection).updateSecret(backend, "DB_HOST", SecretValue("x"), null, null) }
            .hasMessageContaining("dddddddd-0000-4000-8000-000000000001")
        assertThat(mock.requests.none { it.method == "PUT" }).isTrue()
    }

    fun `test the dashboard opens the organization's project`() {
        val connection = connection()
        val provider = SecretProvider.byId(BwsProvider.ID)!!
        assertThat(provider.dashboardUrl(connection, null)).isEqualTo("${mock.baseUrl}/#/sm")
        values(connection, backend)
        assertThat(provider.dashboardUrl(connection, backend)).isEqualTo("${mock.baseUrl}/#/sm/${MockBws.ORGANIZATION}/projects/${MockBws.BACKEND}/secrets")
    }

    fun `test launches resolve bws references by project name and ID`() {
        val connection = connection()
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = MockBws.BACKEND
            environment = BwsProvider.ENVIRONMENT
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "DB_PASSWORD" to "bws://DB_PASSWORD",
                    "URL" to "bws://Web/PUBLIC_URL",
                    "ALL" to "bws://${MockBws.WEB}/*",
                ),
            ),
        )
        assertThat(result.environment)
            .containsEntry("DB_PASSWORD", "backend-pass")
            .containsEntry("URL", "https://example.com")
            .containsEntry("PUBLIC_URL", "https://example.com")
        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("X" to "bws://MISSING"))) }.isInstanceOf(SecretProviderException::class.java)
        ProjectSecretsSettings.getInstance(project).update { restrictToBoundProject = true }
        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("URL" to "bws://Web/PUBLIC_URL"))) }.isInstanceOf(SecretProviderException::class.java)
        assertThat(resolver.resolve(resolver.plan(mapOf("P" to "bws://Backend/DB_PASSWORD"))).environment).containsEntry("P", "backend-pass")
    }
}
