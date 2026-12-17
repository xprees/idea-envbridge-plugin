package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.cloudflare.CloudflareAuthMethods
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.cloudflare.CloudflareSync.Action
import cz.xprees.secrets.cloudflare.DotEnvSyncSource
import cz.xprees.secrets.cloudflare.ProviderSyncSource
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat

/** *Sync to Cloudflare…* end to end against [MockCloudflare] (and [MockInfisical] as a source), without the dialog. */
class CloudflareSyncPlatformTest : BasePlatformTestCase() {
    private lateinit var cloudflare: MockCloudflare
    private lateinit var infisical: MockInfisical
    private lateinit var cf: SecretConnection
    private lateinit var inf: SecretConnection

    private val store get() = CloudflareSync.target(cf, MockCloudflare.ACCOUNT, ProviderEnvironment("store:${MockCloudflare.STORE}", "Secrets Store default_secrets_store"))
    private fun worker(name: String) = CloudflareSync.target(cf, MockCloudflare.ACCOUNT, ProviderEnvironment("worker:$name", "Worker $name"))

    /** A source with fixed values, counting how often values were read. */
    private class FixedSource(private val values: Map<String, String>, override val complete: Boolean = true) : CloudflareSync.SyncSource {
        var reads = 0
        override val label = "test source"
        override fun keys() = values.keys.map { CloudflareSync.SourceKey(it) }
        override fun values(keys: Set<String>): Map<String, SecretValue> {
            reads++
            return values.filterKeys { it in keys }.mapValues { SecretValue(it.value) }
        }
    }

    override fun setUp() {
        super.setUp()
        cloudflare = MockCloudflare()
        infisical = MockInfisical()
        cf = SecretConnection("cf-sync-${System.nanoTime()}", CloudflareProvider.ID, "Cloudflare", cloudflare.baseUrl, CloudflareAuthMethods.API_TOKEN)
        CredentialVault.set(cf.id, CredentialVault.secretOptionSlot(CloudflareAuthMethods.OPTION_API_TOKEN), "cf-user-token")
        inf = SecretConnection(
            "inf-sync-${System.nanoTime()}", InfisicalProvider.ID, "Infisical", infisical.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
            mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to infisical.clientId),
        )
        CredentialVault.set(inf.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), infisical.clientSecret)
        SecretsAppSettings.getInstance().setConnections(listOf(inf, cf))
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = inf.id
            projectId = "p1"
            environment = "dev"
            path = null
            useProjectFile = false
        }
        SecretsService.getInstance().invalidate()
    }

    override fun tearDown() {
        try {
            SecretsAppSettings.getInstance().state.readOnly = false
            CredentialVault.removeAll(cf.id, listOf(CloudflareAuthMethods.OPTION_API_TOKEN))
            CredentialVault.removeAll(inf.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null }
            SecretsService.getInstance().invalidate()
            cloudflare.close()
            infisical.close()
        } finally {
            super.tearDown()
        }
    }

    private fun rows(source: CloudflareSync.SyncSource, target: CloudflareSync.Target, mapping: CloudflareSync.NameMapping = CloudflareSync.NameMapping()) =
        CloudflareSync.diff(source.keys(), CloudflareSync.targetSecrets(target), mapping, source.complete)

    private fun List<CloudflareSync.Row>.tick(vararg names: String) = map { if (it.name in names) it.copy(selected = true) else it }

    private fun run(
        target: CloudflareSync.Target,
        rows: List<CloudflareSync.Row>,
        source: CloudflareSync.SyncSource,
        confirmDelete: (Int) -> Boolean = { error("no deletes expected") },
        confirmProduction: () -> Boolean = { error("not production") },
        options: CloudflareSync.Options = CloudflareSync.Options(),
    ) = CloudflareSync.run(project, target, rows, source, options, confirmDelete, confirmProduction)

    private val storeSecrets get() = cloudflare.storeSecrets[MockCloudflare.STORE]!!.associateBy { it.name }

    fun `test adds by default, overwrites only when ticked`() {
        val source = FixedSource(mapOf("NEW_ONE" to "new-value-1", "DB_PASSWORD" to "db-value-2"))
        val rows = rows(source, store)
        assertThat(rows.map { Triple(it.name, it.action, it.selected) }).containsExactly(
            Triple("NEW_ONE", Action.ADD, true),
            Triple("DB_PASSWORD", Action.OVERWRITE, false),
            Triple("API_KEY", Action.DELETE, false),
        )
        val report = run(store, rows, source)
        assertThat(report.added).containsExactly("NEW_ONE")
        assertThat(report.overwritten).isEmpty()
        assertThat(storeSecrets["NEW_ONE"]!!.value).isEqualTo("new-value-1")
        assertThat(storeSecrets["NEW_ONE"]!!.scopes).containsExactly("workers")
        assertThat(storeSecrets["DB_PASSWORD"]!!.value).isEqualTo("store-db-pass")
        assertThat(storeSecrets).containsKey("API_KEY")

        val again = run(store, rows(source, store).tick("DB_PASSWORD"), source)
        assertThat(again.overwritten).containsExactly("DB_PASSWORD")
        assertThat(storeSecrets["DB_PASSWORD"]!!.value).isEqualTo("db-value-2")
    }

    fun `test deletes only when ticked and confirmed`() {
        val source = FixedSource(mapOf("DB_PASSWORD" to "d"))
        val rows = rows(source, store).tick("API_KEY")
        var asked = 0
        val declined = run(store, rows, source, confirmDelete = { asked = it; false })
        assertThat(asked).isEqualTo(1)
        assertThat(declined.refused).contains("Cancelled")
        assertThat(source.reads).isZero()
        assertThat(storeSecrets).containsKey("API_KEY")

        val confirmed = run(store, rows, source, confirmDelete = { true })
        assertThat(confirmed.deleted).containsExactly("API_KEY")
        assertThat(storeSecrets).doesNotContainKey("API_KEY")
    }

    fun `test a Worker gets every change in one version, with a mapped name`() {
        val source = FixedSource(mapOf("APP_SESSION" to "s1", "APP_TOKEN" to "t1"))
        val rows = rows(source, worker("web"), CloudflareSync.NameMapping(stripPrefix = "APP_"))
        assertThat(rows.map { it.name }).containsExactly("SESSION", "TOKEN")
        val report = run(worker("web"), rows, source)
        assertThat(report.added).containsExactly("SESSION", "TOKEN")
        assertThat(cloudflare.workerSecrets["${MockCloudflare.ACCOUNT}/web"]).containsOnlyKeys("SESSION", "TOKEN")
        assertThat(cloudflare.bulkVersions.get()).isEqualTo(1)
    }

    fun `test a partial failure reports each row and doesn't stop the rest, without values`() {
        cloudflare.refusedNames += "BAD_ONE"
        val source = FixedSource(mapOf("GOOD_ONE" to "good-secret-xyz", "BAD_ONE" to "bad-secret-xyz", "LATER" to "later-secret-xyz"))
        val report = run(worker("web"), rows(source, worker("web")), source)
        assertThat(report.added).containsExactlyInAnyOrder("GOOD_ONE", "LATER")
        assertThat(report.failed.map { it.name }).containsExactly("BAD_ONE")
        assertThat(report.summary()).isEqualTo("2 added, 0 overwritten, 0 deleted, 1 failed")
        val text = report.summary() + report.failureDetails() + report.toString()
        assertThat(text).contains("BAD_ONE").doesNotContain("good-secret-xyz", "bad-secret-xyz", "later-secret-xyz")
        assertThat(cloudflare.requests).allSatisfy { assertThat(it.path + it.query).doesNotContain("secret-xyz") }
    }

    fun `test read-only refuses before reading or sending anything`() {
        val source = FixedSource(mapOf("NEW_ONE" to "v"))
        val rows = rows(source, store)
        SecretsAppSettings.getInstance().state.readOnly = true
        val before = cloudflare.requests.size
        val report = run(store, rows, source)
        assertThat(report.refused).contains("Read-only")
        assertThat(source.reads).isZero()
        assertThat(cloudflare.requests.size).isEqualTo(before)
    }

    fun `test a production target is confirmed first`() {
        cloudflare.workerSecrets["${MockCloudflare.ACCOUNT}/prod-api"] = java.util.concurrent.ConcurrentHashMap()
        val source = FixedSource(mapOf("K" to "v"))
        val target = worker("prod-api")
        val rows = rows(source, target)
        assertThat(run(target, rows, source, confirmProduction = { false }).refused).contains("Cancelled")
        assertThat(cloudflare.workerSecrets["${MockCloudflare.ACCOUNT}/prod-api"]).isEmpty()
        assertThat(run(target, rows, source, confirmProduction = { true }).added).containsExactly("K")
        // A store is matched by its name too
        assertThat(store.label).isEqualTo("store:default_secrets_store")
    }

    fun `test a suffix-named production Worker is confirmed too (ENV-14)`() {
        // Wrangler names an env's Worker `<name>-<env>`, so the production Worker is `api-production`, not `production-api`
        assertThat(CloudflareSync.needsProductionConfirmation(project, worker("api-production"))).isTrue()
        assertThat(CloudflareSync.needsProductionConfirmation(project, worker("api-prod"))).isTrue()
        assertThat(CloudflareSync.needsProductionConfirmation(project, worker("api-preprod"))).isFalse()
        assertThat(CloudflareSync.needsProductionConfirmation(project, worker("api-staging"))).isFalse()
        assertThat(ProdGuard.needsConfirmation(project, "worker:api-production")).isTrue()
    }

    fun `test syncing an environment of another provider reads its values when the sync runs`() {
        val source = ProviderSyncSource(inf, SecretScope("p1", "prod"))
        val rows = rows(source, store).tick("DB_PASSWORD")
        assertThat(rows.map { it.name to it.action }).containsExactly("PROD_ONLY" to Action.ADD, "DB_PASSWORD" to Action.OVERWRITE, "API_KEY" to Action.DELETE)
        val report = run(store, rows, source, confirmProduction = { true }, options = CloudflareSync.Options("from Infisical", null))
        assertThat(report.failed).isEmpty()
        assertThat(storeSecrets["PROD_ONLY"]!!.value).isEqualTo("p")
        assertThat(storeSecrets["PROD_ONLY"]!!.comment).isEqualTo("from Infisical")
        assertThat(storeSecrets["PROD_ONLY"]!!.scopes).isNull()
        assertThat(storeSecrets["DB_PASSWORD"]!!.value).isEqualTo("prod-pass")

        // Some secrets only: nothing else of the target is offered for deleting
        val selected = ProviderSyncSource(inf, SecretScope("p1", "prod"), setOf("PROD_ONLY"))
        assertThat(rows(selected, worker("web")).map { it.name to it.action }).containsExactly("PROD_ONLY" to Action.ADD)
    }

    fun `test a dotenv file syncs plain values and resolved references`() {
        assertNotNull(KeysIndex.getInstance(project).refreshNow())
        myFixture.configureByText(
            ".env.production",
            "PLAIN=plain-value\nQUOTED=\"two words\"\nREF=infisical://DB_PASSWORD\nEMPTY=\nCF=cloudflare://worker/api/STRIPE_KEY\nALL=infisical://prod/*\n",
        )
        val document = myFixture.editor.document
        val source = DotEnvSyncSource(project, ".env.production") { document.text }
        val keys = source.keys().associate { it.key to it.problem }
        assertThat(keys["PLAIN"]).isNull()
        assertThat(keys["REF"]).isNull()
        assertThat(keys["EMPTY"]).contains("empty")
        assertThat(keys["CF"]).contains("write-only")
        assertThat(keys["ALL"]).contains("whole scope")

        val rows = rows(source, worker("web"))
        assertThat(rows.filter { it.selected }.map { it.name }).containsExactly("PLAIN", "QUOTED", "REF")
        // Values are read when the sync runs: an edit after the comparison counts
        com.intellij.openapi.command.WriteCommandAction.runWriteCommandAction(project) { document.setText(document.text.replace("plain-value", "edited-value")) }
        val report = run(worker("web"), rows, source)
        assertThat(report.failed).isEmpty()
        val web = cloudflare.workerSecrets["${MockCloudflare.ACCOUNT}/web"]!!
        assertThat(web["PLAIN"]).isEqualTo("secret_text" to "edited-value")
        assertThat(web["QUOTED"]).isEqualTo("secret_text" to "two words")
        // .env.production reads the prod environment, as a launch does
        assertThat(web["REF"]).isEqualTo("secret_text" to "prod-pass")
        assertThat(web).doesNotContainKeys("EMPTY", "CF", "ALL")
    }
}
