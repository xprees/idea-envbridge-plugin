package cz.xprees.secrets

import cz.xprees.secrets.cloudflare.CloudflareApi
import cz.xprees.secrets.cloudflare.CloudflareGrammar
import cz.xprees.secrets.cloudflare.CloudflareHttp
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.EnvResolution
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.After
import org.junit.Before
import org.junit.Test

/** The Cloudflare API client against [MockCloudflare], the grammar, and how resolution skips write-only references. */
class CloudflareTest {
    private lateinit var mock: MockCloudflare
    private lateinit var api: CloudflareApi
    private val token = "cf-user-token"

    @Before
    fun setUp() {
        mock = MockCloudflare()
        api = CloudflareApi(CloudflareHttp(mock.baseUrl))
        SecretReference.grammarOverrides[CloudflareGrammar.SCHEME] = CloudflareGrammar
    }

    @After
    fun tearDown() {
        SecretReference.grammarOverrides.remove(CloudflareGrammar.SCHEME)
        mock.close()
    }

    private fun failure(call: () -> Unit): SecretProviderException = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e
    }

    @Test
    fun `token is verified and sent only in the Authorization header`() {
        assertThat(api.verifyToken(token).status).isEqualTo("active")
        assertThat(api.verifyAccountToken("cf-account-token", MockCloudflare.ACCOUNT).status).isEqualTo("active")
        val refused = failure { api.verifyToken("cf-account-token") }
        assertThat(refused.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(refused.message).contains("Invalid API Token").doesNotContain("cf-account-token")
        assertThat(mock.requests).allSatisfy { request ->
            assertThat(request.path + request.query + request.body).doesNotContain("cf-user-token").doesNotContain("cf-account-token")
        }
        assertThat(mock.requests.first().authorization).isEqualTo("Bearer cf-user-token")
    }

    @Test
    fun `listings follow every page`() {
        mock.maxPerPage = 1
        assertThat(api.accounts(token).map { it.name }).containsExactly("Acme", "Side project")
        assertThat(api.storeSecrets(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE).map { it.name }).containsExactly("DB_PASSWORD", "API_KEY")
        val pages = mock.requests.filter { it.path.endsWith("/secrets") }.map { it.query["page"] }
        assertThat(pages).containsExactly("1", "2")
    }

    @Test
    fun `secrets are listed with metadata and never a value`() {
        val secrets = api.storeSecrets(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE)
        val db = secrets.first { it.name == "DB_PASSWORD" }
        assertThat(db.comment).isEqualTo("production database")
        assertThat(db.scopes).containsExactly("workers")
        assertThat(db.modified).isEqualTo("2026-03-02T10:00:00Z")
        assertThat(secrets.first { it.name == "API_KEY" }.scopes).isNull()
        assertThat(api.workerSecrets(token, MockCloudflare.ACCOUNT, "api").map { it.name to it.type })
            .containsExactly("SIGNING" to "secret_key", "STRIPE_KEY" to "secret_text")
        assertThat(api.scripts(token, MockCloudflare.ACCOUNT).map { it.name }).containsExactly("api", "web")
    }

    @Test
    fun `envelope errors become provider exceptions with Cloudflare's message`() {
        val notFound = failure { api.workerSecrets(token, MockCloudflare.ACCOUNT, "nope") }
        assertThat(notFound.kind).isEqualTo(Kind.NOT_FOUND)
        assertThat(notFound.message).contains("This Worker does not exist on your account (10007)")

        mock.failNextWithSuccessFalse = true
        val unsuccessful = failure { api.scripts(token, MockCloudflare.ACCOUNT) }
        assertThat(unsuccessful.kind).isEqualTo(Kind.SERVER)
        assertThat(unsuccessful.message).contains("Could not route")

        mock.noStorePermission += token
        val forbidden = failure { api.stores(token, MockCloudflare.ACCOUNT) }
        assertThat(forbidden.kind).isEqualTo(Kind.FORBIDDEN)
        assertThat(forbidden.message).contains("Secrets Store Read")
    }

    @Test
    fun `a value echoed in an error is masked, and values travel only in request bodies`() {
        mock.echoValueInNextError = true
        val created = failure { api.createStoreSecret(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE, "NEW", "hunter2-value", "", null) }
        assertThat(created.message).contains("invalid secret value").doesNotContain("hunter2-value")

        mock.echoValueInNextError = true
        val put = failure { api.putWorkerSecret(token, MockCloudflare.ACCOUNT, "api", "NEW", "worker-value-42") }
        assertThat(put.message).doesNotContain("worker-value-42")

        api.putWorkerSecret(token, MockCloudflare.ACCOUNT, "web", "TOKEN", "ok-value")
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]!!["TOKEN"]).isEqualTo("secret_text" to "ok-value")
        assertThat(mock.requests).allSatisfy { assertThat(it.path + it.query + it.authorization).doesNotContain("ok-value", "hunter2-value") }
    }

    @Test
    fun `store writes create, patch, duplicate and delete`() {
        val created = api.createStoreSecret(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE, "NEW", "v1", "a comment", listOf("workers", "ai_gateway"))!!
        assertThat(created.scopes).containsExactly("workers", "ai_gateway")
        api.editStoreSecret(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE, created.id, "NEW", value = "v2", setScopes = true, scopes = null)
        val stored = mock.storeSecrets[MockCloudflare.STORE]!!.first { it.name == "NEW" }
        assertThat(stored.value).isEqualTo("v2")
        assertThat(stored.scopes).isNull()
        assertThat(stored.comment).isEqualTo("a comment")
        val copy = api.duplicateStoreSecret(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE, created.id, "NEWER", "c", null)!!
        assertThat(mock.storeSecrets[MockCloudflare.STORE]!!.first { it.id == copy.id }.value).isEqualTo("v2")
        api.deleteStoreSecret(token, MockCloudflare.ACCOUNT, MockCloudflare.STORE, created.id, "NEW")
        assertThat(mock.storeSecrets[MockCloudflare.STORE]!!.map { it.name }).doesNotContain("NEW").contains("NEWER")
    }

    @Test
    fun `grammar names stores and Workers`() {
        val store = SecretReference.parse("cloudflare://store/default_secrets_store/DB_PASSWORD?account=abc", listOf("cloudflare"))!!
        assertThat(store.environment).isEqualTo("store:default_secrets_store")
        assertThat(store.key).isEqualTo("DB_PASSWORD")
        assertThat(store.projectId).isEqualTo("abc")
        assertThat(store.format()).isEqualTo("cloudflare://store/default_secrets_store/DB_PASSWORD?account=abc")
        val worker = SecretReference.parse("cloudflare://worker/api/*", listOf("cloudflare"))!!
        assertThat(worker.isScope).isTrue()
        assertThat(CloudflareGrammar.parseEnvironment(worker.environment!!)).isEqualTo("worker" to "api")
        assertThatThrownBy { SecretReference.parse("cloudflare://kv/x/Y", listOf("cloudflare")) }.hasMessageContaining("store or worker")
        assertThatThrownBy { SecretReference.parse("cloudflare://DB_PASSWORD", listOf("cloudflare")) }.hasMessageContaining("cloudflare://store/")
        val built = CloudflareGrammar.build("cloudflare", SecretScope("acc", "worker:api"), "KEY", null)
        assertThat(built.format()).isEqualTo("cloudflare://worker/api/KEY?account=acc")
        assertThat(CloudflareGrammar.boundReference("cloudflare", null, "KEY")).isNull()
    }

    @Test
    fun `resolution leaves write-only references out with a warning`() {
        val writeOnly = mapOf("cloudflare" to "values can't be read from Cloudflare")
        val plan = EnvResolution.plan(
            mapOf("PLAIN" to "1", "STRIPE" to "cloudflare://worker/api/STRIPE_KEY", "BROKEN" to "cloudflare://nonsense"),
            listOf("cloudflare", "infisical"),
            writeOnly,
        )
        assertThat(plan.errors).isEmpty()
        assertThat(plan.references).isEmpty()
        assertThat(plan.skipped.keys).containsExactly("STRIPE", "BROKEN")
        val result = EnvResolution.resolve(plan, defaults = { error("not asked") }) { _, _ -> error("nothing is fetched") }
        assertThat(result.environment).containsOnlyKeys("PLAIN")
        assertThat(result.warnings).anySatisfy { assertThat(it).startsWith("STRIPE: values can't be read from Cloudflare") }
    }
}
