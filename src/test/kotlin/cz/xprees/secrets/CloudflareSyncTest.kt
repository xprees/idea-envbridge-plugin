package cz.xprees.secrets

import cz.xprees.secrets.cloudflare.CloudflareApi
import cz.xprees.secrets.cloudflare.CloudflareHttp
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.cloudflare.CloudflareSync.Action
import cz.xprees.secrets.cloudflare.CloudflareSync.NameCase
import cz.xprees.secrets.cloudflare.CloudflareSync.NameMapping
import cz.xprees.secrets.cloudflare.CloudflareSync.SourceKey
import cz.xprees.secrets.cloudflare.CloudflareSync.TargetSecret
import cz.xprees.secrets.cloudflare.CloudflareSyncWriter
import cz.xprees.secrets.core.model.SecretValue
import org.assertj.core.api.Assertions.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Test

/** *Sync to Cloudflare…*: the name diff, name mapping, and the writer against [MockCloudflare] (batches, bulk, partial failures). */
class CloudflareSyncTest {
    private lateinit var mock: MockCloudflare
    private lateinit var writer: CloudflareSyncWriter

    @Before
    fun setUp() {
        mock = MockCloudflare()
        writer = CloudflareSyncWriter(CloudflareApi(CloudflareHttp(mock.baseUrl)), "cf-user-token", MockCloudflare.ACCOUNT)
    }

    @After
    fun tearDown() = mock.close()

    private fun keys(vararg names: String) = names.map { SourceKey(it) }

    private fun write(name: String, value: String, action: Action = Action.ADD) = CloudflareSync.Write(name, action, SecretValue(value))

    @Test
    fun `names map by stripping a prefix, casing, then adding a prefix`() {
        assertThat(NameMapping().map("db_url")).isEqualTo("db_url")
        assertThat(NameMapping(stripPrefix = "APP_").map("APP_DB_URL")).isEqualTo("DB_URL")
        // Only a real prefix is stripped, never the whole name
        assertThat(NameMapping(stripPrefix = "APP_").map("APP_")).isEqualTo("APP_")
        assertThat(NameMapping(stripPrefix = "APP_").map("OTHER")).isEqualTo("OTHER")
        assertThat(NameMapping(case = NameCase.UPPER).map("db.url")).isEqualTo("DB.URL")
        assertThat(NameMapping(stripPrefix = "VITE_", addPrefix = "web_", case = NameCase.LOWER).map("VITE_API_KEY")).isEqualTo("web_api_key")
    }

    @Test
    fun `the diff adds missing names, offers overwrites and deletions unticked`() {
        val rows = CloudflareSync.diff(keys("NEW", "SHARED"), listOf(TargetSecret("SHARED"), TargetSecret("OLD")), NameMapping())
        assertThat(rows).containsExactly(
            CloudflareSync.Row("NEW", "NEW", Action.ADD, selected = true),
            CloudflareSync.Row("SHARED", "SHARED", Action.OVERWRITE, selected = false),
            CloudflareSync.Row(null, "OLD", Action.DELETE, selected = false),
        )
        // A selection of secrets says nothing about the rest of the target
        assertThat(CloudflareSync.diff(keys("NEW"), listOf(TargetSecret("OLD")), NameMapping(), includeOnlyInCloudflare = false).map { it.action })
            .containsExactly(Action.ADD)
    }

    @Test
    fun `the diff compares mapped names exactly`() {
        val rows = CloudflareSync.diff(keys("APP_KEY", "app_other"), listOf(TargetSecret("KEY"), TargetSecret("key")), NameMapping(stripPrefix = "APP_"))
        assertThat(rows.map { Triple(it.sourceKey, it.name, it.action) }).containsExactly(
            Triple("app_other", "app_other", Action.ADD),
            Triple("APP_KEY", "KEY", Action.OVERWRITE),
            Triple(null, "key", Action.DELETE),
        )
    }

    @Test
    fun `rows that can't be synced are never ticked and say why`() {
        val rows = CloudflareSync.diff(
            listOf(SourceKey("HIDDEN", "its value can't be read"), SourceKey("a"), SourceKey("A"), SourceKey("WITH SPACE"), SourceKey("SIGNING")),
            listOf(TargetSecret("SIGNING", writable = false), TargetSecret("KEY_BINDING", writable = false)),
            NameMapping(case = NameCase.UPPER),
        )
        val byName = rows.groupBy { it.sourceKey }
        assertThat(byName["HIDDEN"]!!.single().problem).contains("can't be read")
        assertThat(byName["a"]!!.single().problem).contains("a and A would all become A")
        assertThat(byName["WITH SPACE"]!!.single().problem).contains("whitespace")
        assertThat(byName["SIGNING"]!!.single().problem).contains("secret_key")
        assertThat(byName[null]!!.single().problem).contains("secret_key")
        assertThat(rows).allSatisfy { assertThat(it.selected).isFalse() }
    }

    @Test
    fun `store adds go in one batch with scopes, overwrites patch only the value, deletes by ID`() {
        val outcomes = writer.store(
            MockCloudflare.STORE,
            listOf(write("ONE", "v-one"), write("TWO", "v-two"), write("DB_PASSWORD", "v-db", Action.OVERWRITE)),
            listOf("API_KEY", "GONE_ALREADY"),
            CloudflareSync.Options("synced", listOf("workers", "ai_gateway")),
        )
        assertThat(outcomes).allSatisfy { assertThat(it.ok).isTrue() }
        val secrets = mock.storeSecrets[MockCloudflare.STORE]!!.associateBy { it.name }
        assertThat(secrets.keys).containsExactlyInAnyOrder("DB_PASSWORD", "ONE", "TWO")
        assertThat(secrets["ONE"]!!.value).isEqualTo("v-one")
        assertThat(secrets["ONE"]!!.comment).isEqualTo("synced")
        assertThat(secrets["ONE"]!!.scopes).containsExactly("workers", "ai_gateway")
        // The overwrite kept the comment and scopes
        assertThat(secrets["DB_PASSWORD"]!!.value).isEqualTo("v-db")
        assertThat(secrets["DB_PASSWORD"]!!.comment).isEqualTo("production database")
        assertThat(mock.requests.count { it.method == "POST" }).isEqualTo(1)
        assertThat(mock.requests).allSatisfy { assertThat(it.path + it.query).doesNotContain("v-one", "v-two", "v-db") }
    }

    @Test
    fun `a refused store batch is retried one by one, so only the bad secret fails`() {
        mock.refusedNames += "BAD"
        val outcomes = writer.store(MockCloudflare.STORE, listOf(write("GOOD", "g1"), write("BAD", "b1"), write("ALSO", "a1")), emptyList(), CloudflareSync.Options())
        assertThat(outcomes.filter { it.ok }.map { it.name }).containsExactlyInAnyOrder("GOOD", "ALSO")
        assertThat(outcomes.single { !it.ok }.let { it.name to it.error }).satisfies({ (name, error) ->
            assertThat(name).isEqualTo("BAD")
            assertThat(error).contains("not allowed").doesNotContain("b1")
        })
        assertThat(mock.storeSecrets[MockCloudflare.STORE]!!.map { it.name }).contains("GOOD", "ALSO").doesNotContain("BAD")
    }

    @Test
    fun `adds and overwrites are checked against the target as it is now`() {
        val outcomes = writer.store(
            MockCloudflare.STORE,
            listOf(write("API_KEY", "x"), write("MISSING", "y", Action.OVERWRITE), write("EMPTY", "")),
            emptyList(),
            CloudflareSync.Options(),
        ).associateBy { it.name }
        assertThat(outcomes["API_KEY"]!!.error).contains("exists now")
        assertThat(outcomes["MISSING"]!!.error).contains("no longer exists")
        assertThat(outcomes["EMPTY"]!!.error).contains("empty")
        assertThat(mock.storeSecrets[MockCloudflare.STORE]!!.first { it.name == "API_KEY" }.value).isEqualTo("store-api-key")
    }

    @Test
    fun `a value echoed in an error is masked`() {
        mock.echoValueInNextError = true
        val outcome = writer.store(MockCloudflare.STORE, listOf(write("ECHO", "super-secret-value")), emptyList(), CloudflareSync.Options()).single()
        // The batch error echoed it; the retry went through
        assertThat(outcome.ok).isTrue()
        mock.echoValueInNextError = true
        val worker = writer.worker("web", listOf(write("ECHO", "another-secret-value")), emptyList())
        assertThat(worker.single().ok).isTrue()
        mock.refusedNames += "LOUD"
        mock.echoValueInNextError = true
        val failed = writer.worker("web", listOf(write("LOUD", "loud-secret-value"), write("QUIET", "quiet-secret-value")), emptyList())
        assertThat(failed.joinToString { it.error.orEmpty() }).doesNotContain("loud-secret-value", "quiet-secret-value")
    }

    @Test
    fun `Worker changes go in one bulk request, one new version`() {
        val outcomes = writer.worker("api", listOf(write("NEW_ONE", "n1"), write("STRIPE_KEY", "sk_new", Action.OVERWRITE)), listOf("SIGNING", "NOT_THERE"))
        val byName = outcomes.associateBy { it.name }
        assertThat(byName["NEW_ONE"]!!.ok).isTrue()
        assertThat(byName["STRIPE_KEY"]!!.ok).isTrue()
        assertThat(byName["NOT_THERE"]!!.ok).isTrue()
        // A secret_key binding is Wrangler's
        assertThat(byName["SIGNING"]!!.error).contains("secret_key")
        assertThat(mock.bulkVersions.get()).isEqualTo(1)
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/api"]).containsEntry("NEW_ONE", "secret_text" to "n1").containsEntry("STRIPE_KEY", "secret_text" to "sk_new")
        assertThat(mock.requests.none { it.method == "PUT" }).isTrue()
        val bulk = mock.requests.single { it.path.endsWith("/secrets-bulk") }
        assertThat(bulk.method).isEqualTo("PATCH")
        assertThat(bulk.body).contains("\"secrets\"", "\"type\":\"secret_text\"")
    }

    @Test
    fun `a refused bulk request falls back to one request per secret`() {
        mock.refusedNames += "BAD"
        mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]!!["OLD"] = "secret_text" to "o"
        val outcomes = writer.worker("web", listOf(write("GOOD", "g"), write("BAD", "b")), listOf("OLD")).associateBy { it.name }
        assertThat(outcomes["GOOD"]!!.ok).isTrue()
        assertThat(outcomes["OLD"]!!.ok).isTrue()
        assertThat(outcomes["BAD"]!!.error).contains("not allowed")
        assertThat(mock.bulkVersions.get()).isZero()
        assertThat(mock.workerSecrets["${MockCloudflare.ACCOUNT}/web"]).containsOnlyKeys("GOOD")
    }

    @Test
    fun `the report counts outcomes without values`() {
        val report = CloudflareSync.Report(
            "worker:api",
            listOf(CloudflareSync.Outcome("A", Action.ADD), CloudflareSync.Outcome("B", Action.OVERWRITE), CloudflareSync.Outcome("C", Action.DELETE, "refused")),
        )
        assertThat(report.summary()).isEqualTo("1 added, 1 overwritten, 0 deleted, 1 failed")
        assertThat(report.failureDetails()).isEqualTo("C: refused")
    }
}
