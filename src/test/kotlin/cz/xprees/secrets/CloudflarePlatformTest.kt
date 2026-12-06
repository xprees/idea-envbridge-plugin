package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.cloudflare.CloudflareAuthMethods
import cz.xprees.secrets.cloudflare.CloudflareGrammar
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretMetadata
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat

class CloudflarePlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockCloudflare
    private val connections = mutableListOf<SecretConnection>()

    private val storeScope get() = SecretScope(MockCloudflare.ACCOUNT, CloudflareGrammar.environment("store", MockCloudflare.STORE))
    private val apiWorker get() = SecretScope(MockCloudflare.ACCOUNT, "worker:api")

    override fun setUp() {
        super.setUp()
        mock = MockCloudflare()
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, listOf(CloudflareAuthMethods.OPTION_API_TOKEN)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null }
            SecretsService.getInstance().invalidate()
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(token: String? = "cf-user-token", accountId: String? = null): SecretConnection {
        val connection = SecretConnection(
            id = "cloudflare-${System.nanoTime()}",
            providerId = CloudflareProvider.ID,
            name = "Cloudflare ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = CloudflareAuthMethods.API_TOKEN,
            options = listOfNotNull(accountId?.let { CloudflareAuthMethods.OPTION_ACCOUNT_ID to it }).toMap(),
        )
        token?.let { CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(CloudflareAuthMethods.OPTION_API_TOKEN), it) }
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private object Interaction : SignInInteraction {
        override fun openBrowser(url: String) = error("no browser")
        override fun isCancelled(): Boolean = false
    }

    private fun failure(call: () -> Unit): SecretProviderException = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e
    }

    fun `test provider is registered as write-only with the API preset`() {
        val provider = SecretProvider.byScheme("cloudflare")
        assertThat(provider).isInstanceOf(CloudflareProvider::class.java)
        assertThat(provider!!.readsValues).isFalse()
        assertThat(provider.supportsWrites).isTrue()
        assertThat(provider.instancePresets.single().second).isEqualTo("https://api.cloudflare.com/client/v4")
        assertThat(provider.authMethods.map { it.id }).containsExactly(CloudflareAuthMethods.API_TOKEN, CloudflareAuthMethods.WRANGLER)
        val method = provider.authMethods.first()
        assertThat(method.secretOptions.map { it.key }).containsExactly(CloudflareAuthMethods.OPTION_API_TOKEN)
        assertThat(method.description).contains("Secrets Store Read", "Workers Scripts Read", "Unofficial")
        assertThat(method.options.single().validate!!("not-an-id")).isNotNull()
        assertThat(method.options.single().validate!!(MockCloudflare.ACCOUNT)).isNull()
    }

    fun `test sign in checks the token, an account token under its account`() {
        val client = SecretsService.getInstance().client(connection())
        assertThat(client.signIn(Interaction)).startsWith("API token tok01234").contains("2 accounts")

        val accountToken = SecretsService.getInstance().client(connection("cf-account-token", MockCloudflare.ACCOUNT))
        assertThat(accountToken.signIn(Interaction)).contains("Acme")

        assertThat(failure { SecretsService.getInstance().client(connection("cf-expired")).signIn(Interaction) }.kind).isEqualTo(Kind.AUTH_REQUIRED)
        val missing = failure { SecretsService.getInstance().client(connection(token = null)).signIn(Interaction) }
        assertThat(missing.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(mock.requests).allSatisfy { assertThat(it.path + it.query + it.body).doesNotContain("cf-user-token", "cf-account-token") }
    }

    fun `test lists accounts, stores, Workers and secret names without values`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        val projects = service.projects(connection)
        assertThat(projects.map { it.name }).containsExactly("Acme", "Side project")
        val acme = projects.first { it.id == MockCloudflare.ACCOUNT }
        assertThat(acme.environments.map { it.slug }).containsExactly("store:${MockCloudflare.STORE}", "worker:api", "worker:web")
        assertThat(acme.environments.first().name).isEqualTo("Secrets Store default_secrets_store")

        val secrets = service.secrets(connection, storeScope)
        assertThat(secrets.map { it.key }).containsExactly("API_KEY", "DB_PASSWORD")
        assertThat(secrets).allSatisfy {
            assertThat(it.valueHidden).isTrue()
            assertThat(it.value.isEmpty).isTrue()
        }
        val db = secrets.first { it.key == "DB_PASSWORD" }
        assertThat(db.comment).isEqualTo("production database")
        assertThat(db.metadata!!.tags.keys).containsExactly("workers")
        assertThat(secrets.first { it.key == "API_KEY" }.metadata!!.description).contains("inherits the store's scopes")

        val worker = service.secrets(connection, apiWorker)
        assertThat(worker.map { it.key }).containsExactly("SIGNING", "STRIPE_KEY")
        assertThat(worker.first { it.key == "SIGNING" }.metadata!!.tags.keys).containsExactly("secret_key")
        assertThat(service.folders(connection, storeScope)).isEmpty()
        // A store named by its name works too
        assertThat(service.secrets(connection, SecretScope(MockCloudflare.ACCOUNT, "store:default_secrets_store")).map { it.key }).contains("DB_PASSWORD")
    }

    fun `test a token without Secrets Store access still lists Workers, with a note`() {
        val connection = connection()
        mock.noStorePermission += "cf-user-token"
        val acme = SecretsService.getInstance().projects(connection).first { it.id == MockCloudflare.ACCOUNT }
        assertThat(acme.environments.map { it.slug }).containsExactly("worker:api", "worker:web")
        assertThat(SecretProvider.byId(CloudflareProvider.ID)!!.listingNote(connection)).contains("Secrets Stores of Acme: no permission")
    }

    fun `test store secrets are created, changed, rescoped, renamed and deleted`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        service.createSecret(connection, storeScope, "NEW_KEY", SecretValue("v1"), "made here", SecretMetadata(tags = mapOf("workers" to "", "ai_gateway" to "")))
        val stored = { name: String -> mock.storeSecrets[MockCloudflare.STORE]!!.firstOrNull { it.name == name } }
        assertThat(stored("NEW_KEY")!!.value).isEqualTo("v1")
        assertThat(stored("NEW_KEY")!!.scopes).containsExactly("workers", "ai_gateway")
        assertThat(failure { service.createSecret(connection, storeScope, "NEW_KEY", SecretValue("x")) }.message).contains("already has")

        // An empty value keeps the value: only the comment changes
        service.updateSecret(connection, storeScope, "NEW_KEY", SecretValue(""), "new comment")
        assertThat(stored("NEW_KEY")!!.value).isEqualTo("v1")
        assertThat(stored("NEW_KEY")!!.comment).isEqualTo("new comment")
        assertThat(failure { service.updateSecret(connection, storeScope, "NEW_KEY", SecretValue("")) }.message).contains("Enter a new value")
        service.updateSecret(connection, storeScope, "NEW_KEY", SecretValue("v2"))
        assertThat(stored("NEW_KEY")!!.value).isEqualTo("v2")

        val editor = service.metadataEditor(connection, storeScope, "NEW_KEY")!!
        assertThat(editor.tagChoices).contains("workers", "ai_gateway", "access")
        assertThat(editor.current.tags.keys).containsExactly("workers", "ai_gateway")
        service.updateMetadata(connection, storeScope, "NEW_KEY", SecretMetadata(tags = emptyMap()))
        assertThat(stored("NEW_KEY")!!.scopes).isNull()

        // A rename duplicates (keeping the value) and deletes the old one
        service.updateSecret(connection, storeScope, "NEW_KEY", SecretValue(""), null, "RENAMED")
        assertThat(stored("NEW_KEY")).isNull()
        assertThat(stored("RENAMED")!!.value).isEqualTo("v2")

        assertThat(service.deleteSecrets(connection, storeScope, listOf("RENAMED", "MISSING")).mapValues { it.value.isSuccess })
            .isEqualTo(mapOf("RENAMED" to true, "MISSING" to false))
        assertThat(stored("RENAMED")).isNull()
        assertThat(mock.requests).allSatisfy { assertThat(it.path + it.query).doesNotContain("v1", "v2") }
    }

    fun `test Worker secrets are put and deleted, never with an empty value`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        val web = SecretScope(MockCloudflare.ACCOUNT, "worker:web")
        service.createSecret(connection, web, "SESSION_KEY", SecretValue("s3cr3t"))
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]!!["SESSION_KEY"]).isEqualTo("secret_text" to "s3cr3t")
        assertThat(failure { service.createSecret(connection, web, "OTHER", SecretValue("x"), "a comment") }.message).contains("no comment")
        assertThat(failure { service.updateSecret(connection, web, "SESSION_KEY", SecretValue("")) }.message).contains("Enter the new value")
        service.updateSecret(connection, web, "SESSION_KEY", SecretValue("rotated"), null, "SESSION_SECRET")
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]).containsOnlyKeys("SESSION_SECRET")
        assertThat(failure { service.updateSecret(connection, apiWorker, "SIGNING", SecretValue("x")) }.message).contains("secret_key")
        assertThat(service.metadataEditor(connection, web, "SESSION_SECRET")).isNull()
        service.deleteSecrets(connection, web, listOf("SESSION_SECRET"))
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]).isEmpty()
    }

    fun `test read-only refuses every write before a request`() {
        val connection = connection()
        SecretsAppSettings.getInstance().state.readOnly = true
        val before = mock.requests.size
        assertThat(failure { SecretsService.getInstance().createSecret(connection, storeScope, "X", SecretValue("y")) }.message).contains("Read-only")
        assertThat(failure { SecretsService.getInstance().updateSecret(connection, apiWorker, "STRIPE_KEY", SecretValue("y")) }.message).contains("Read-only")
        assertThat(SecretsService.getInstance().metadataEditor(connection, storeScope, "DB_PASSWORD")).isNull()
        assertThat(mock.requests.size).isEqualTo(before)
    }

    fun `test moves and copies out of Cloudflare are refused`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        val entries = service.secrets(connection, storeScope)
        assertThat(failure { service.moveSecrets(connection, storeScope, entries, apiWorker, overwrite = false) }.message).contains("can't be moved or copied")
        assertThat(failure { service.copySecrets(connection, storeScope, entries, apiWorker) }.message).contains("can't be moved or copied")
        assertThat(mock.storeSecrets[MockCloudflare.STORE]!!.map { it.name }).containsExactly("DB_PASSWORD", "API_KEY")
    }

    fun `test launches leave Cloudflare references out with a warning, reading nothing`() {
        connection()
        val resolver = LaunchSecretResolver.getInstance(project)
        val envs = mapOf("PLAIN" to "1", "STRIPE" to "cloudflare://worker/api/STRIPE_KEY?account=${MockCloudflare.ACCOUNT}", "ALL" to "cloudflare://store/default_secrets_store/*")
        assertThat(resolver.hasReferences(envs)).isTrue()
        val before = mock.requests.size
        val result = resolver.resolve(resolver.plan(envs))
        assertThat(result.environment).containsOnlyKeys("PLAIN")
        assertThat(result.warnings).hasSize(2).allSatisfy { assertThat(it).contains("values can't be read from Cloudflare") }
        assertThat(mock.requests.size).isEqualTo(before)
    }

    fun `test a Cloudflare connection is never the bound provider`() {
        val connection = connection()
        ProjectSecretsSettings.getInstance(project).update { connectionId = connection.id; projectId = MockCloudflare.ACCOUNT }
        assertThat(SecretBindingService.getInstance(project).boundProvider()?.id).isNotEqualTo(CloudflareProvider.ID)
    }

    fun `test production guard matches a Worker by its name`() {
        assertThat(ProdGuard.isProduction(project, "worker:prod-api")).isTrue()
        assertThat(ProdGuard.isProduction(project, "worker:api")).isFalse()
    }

    fun `test dashboard links`() {
        val provider = SecretProvider.byId(CloudflareProvider.ID)!!
        val connection = connection()
        assertThat(provider.dashboardUrl(connection, storeScope)).isEqualTo("https://dash.cloudflare.com/${MockCloudflare.ACCOUNT}/secrets-store")
        assertThat(provider.dashboardUrl(connection, apiWorker)).contains("/workers/services/view/api/")
    }
}
