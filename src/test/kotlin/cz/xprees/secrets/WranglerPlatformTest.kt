package cz.xprees.secrets

import com.intellij.codeInsight.daemon.impl.HighlightInfo
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.MockCloudflare.Companion.ACCOUNT
import cz.xprees.secrets.MockCloudflare.Companion.OTHER_ACCOUNT
import cz.xprees.secrets.MockCloudflare.Companion.STORE
import cz.xprees.secrets.cloudflare.CloudflareAuthMethods
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.wrangler.CloudflareIndex
import cz.xprees.secrets.cloudflare.wrangler.SyncToCloudflareFix
import cz.xprees.secrets.cloudflare.wrangler.ToolWindowTarget
import cz.xprees.secrets.cloudflare.wrangler.WranglerGotoDeclarationHandler
import cz.xprees.secrets.cloudflare.wrangler.WranglerModel
import cz.xprees.secrets.cloudflare.wrangler.WranglerSecretsInspection
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.ui.toolwindow.SecretLocation
import org.assertj.core.api.Assertions.assertThat

/** The Wrangler editor support (TOML and JSONC) against [MockCloudflare]: completion, inspection, quick-fixes, navigation. */
class WranglerPlatformTest : BasePlatformTestCase() {
    private lateinit var cloudflare: MockCloudflare
    private lateinit var cf: SecretConnection

    private val unknownStore = "9".repeat(32)

    private val toml = """
        name = "api"
        account_id = "$ACCOUNT"

        [secrets]
        required = ["STRIPE_KEY", "NOT_SET"]

        [[secrets_store_secrets]]
        binding = "DB"
        store_id = "$STORE"
        secret_name = "DB_PASSWORD"

        [env.staging]
        name = "web"
        secrets_store_secrets = [
          { binding = "X", store_id = "$STORE", secret_name = "NOPE" },
          { binding = "Y", store_id = "$unknownStore", secret_name = "WHATEVER" },
        ]
    """.trimIndent()

    private val jsonc = """
        {
          // comments are fine in wrangler.jsonc
          "name": "api",
          "secrets": { "required": ["STRIPE_KEY", "NOT_SET"] },
          "secrets_store_secrets": [
            { "binding": "DB", "store_id": "$STORE", "secret_name": "DB_PASSWORD" },
            { "binding": "X", "store_id": "$STORE", "secret_name": "NOPE" },
            { "binding": "Y", "store_id": "$unknownStore", "secret_name": "WHATEVER" }
          ]
        }
    """.trimIndent()

    override fun setUp() {
        super.setUp()
        cloudflare = MockCloudflare()
        cf = SecretConnection("cf-wrangler-${System.nanoTime()}", CloudflareProvider.ID, "Cloudflare", cloudflare.baseUrl, CloudflareAuthMethods.API_TOKEN)
        CredentialVault.set(cf.id, CredentialVault.secretOptionSlot(CloudflareAuthMethods.OPTION_API_TOKEN), "cf-user-token")
        SecretsAppSettings.getInstance().setConnections(listOf(cf))
        SecretsService.getInstance().invalidate()
        myFixture.enableInspections(WranglerSecretsInspection::class.java)
    }

    override fun tearDown() {
        try {
            CredentialVault.removeAll(cf.id, listOf(CloudflareAuthMethods.OPTION_API_TOKEN))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            CloudflareIndex.getInstance(project).refreshNow()
            cloudflare.close()
        } finally {
            super.tearDown()
        }
    }

    /** Loads the index now, with the secrets of the Workers api and web. */
    private fun load(): CloudflareIndex.Snapshot {
        val index = CloudflareIndex.getInstance(project)
        val snapshot = index.refreshNow()
        snapshot.accounts.forEach { account -> account.workers.forEach { index.loadWorkerSecretsNow(account, it) } }
        return snapshot
    }

    private fun warnings() = myFixture.doHighlighting(HighlightSeverity.WARNING).mapNotNull(HighlightInfo::getDescription)

    fun testModelOfTomlAndJsonc() {
        myFixture.configureByText("wrangler.toml", toml)
        val model = WranglerModel.of(myFixture.file)!!
        assertThat(model.workers.map { it.env to it.script }).containsExactly(null to "api", "staging" to "web")
        assertThat(model.workers.first().required.map { it.value }).containsExactly("STRIPE_KEY", "NOT_SET")
        assertThat(model.bindings.map { Triple(it.env, it.storeId?.value, it.secretName?.value) }).containsExactly(
            Triple(null, STORE, "DB_PASSWORD"),
            Triple("staging", STORE, "NOPE"),
            Triple("staging", unknownStore, "WHATEVER"),
        )
        assertThat(model.bindings.map { it.accountId }.distinct()).containsExactly(ACCOUNT)

        myFixture.configureByText("wrangler.jsonc", jsonc)
        val json = WranglerModel.of(myFixture.file)!!
        assertThat(json.workers.single().script).isEqualTo("api")
        assertThat(json.bindings.map { it.secretName?.value }).containsExactly("DB_PASSWORD", "NOPE", "WHATEVER")

        // An environment without a name of its own is <name>-<env>
        myFixture.configureByText("wrangler.toml", "name = \"api\"\n[env.production.secrets]\nrequired = [\"A\"]\n")
        assertThat(WranglerModel.of(myFixture.file)!!.workers.map { it.script }).containsExactly("api", "api-production")

        // Other TOML / JSON files aren't Wrangler files
        myFixture.configureByText("Cargo.toml", toml)
        assertThat(WranglerModel.of(myFixture.file)).isNull()
    }

    fun testInspectionInToml() {
        load()
        myFixture.configureByText("wrangler.toml", toml)
        val warnings = warnings()
        assertThat(warnings).contains(
            "Secrets Store default_secrets_store has no secret NOPE",
            "No Cloudflare Secrets Store has the ID $unknownStore",
            "Secret NOT_SET isn't set on Worker api in Cloudflare",
        )
        assertThat(warnings.filter { it.contains("DB_PASSWORD") || it.contains("STRIPE_KEY") || it.contains("WHATEVER") }).isEmpty()
    }

    fun testInspectionInJsoncAndQuickFixes() {
        load()
        myFixture.configureByText("wrangler.jsonc", jsonc.replace("\"NOPE\"", "\"NO<caret>PE\""))
        assertThat(warnings()).contains(
            "Secrets Store default_secrets_store has no secret NOPE",
            "No Cloudflare Secrets Store has the ID $unknownStore",
            "Secret NOT_SET isn't set on Worker api in Cloudflare",
        )
        val fixes = myFixture.getAllQuickFixes().map { it.text }
        assertThat(fixes).contains(
            "Create secret NOPE in Cloudflare (store:default_secrets_store)…",
            "Sync to Cloudflare (store:default_secrets_store)…",
        )
    }

    fun testWorkerFixesTargetTheWorker() {
        load()
        myFixture.configureByText("wrangler.toml", toml.replace("\"NOT_SET\"", "\"NOT<caret>_SET\""))
        assertThat(myFixture.getAllQuickFixes().map { it.text }).contains(
            "Create secret NOT_SET in Cloudflare (worker:api)…",
            "Sync to Cloudflare (worker:api)…",
        )
    }

    fun testQuietWithoutConnectionOrPermission() {
        SecretsAppSettings.getInstance().setConnections(emptyList())
        load()
        myFixture.configureByText("wrangler.toml", toml)
        assertThat(warnings().filter { it.contains("Cloudflare") || it.contains("Secrets Store") }).isEmpty()

        // A token that may not read the Secrets Store: no store is called unknown, no name missing
        SecretsAppSettings.getInstance().setConnections(listOf(cf))
        cloudflare.noStorePermission += "cf-user-token"
        SecretsService.getInstance().invalidate()
        load()
        myFixture.configureByText("wrangler.toml", toml)
        assertThat(warnings().filter { it.contains("Secrets Store") }).isEmpty()
        // ... while the Worker check still works
        assertThat(warnings()).contains("Secret NOT_SET isn't set on Worker api in Cloudflare")
    }

    fun testAccountIdLimitsTheAccounts() {
        load()
        myFixture.configureByText("wrangler.toml", toml.replace(ACCOUNT, OTHER_ACCOUNT))
        // The other account has no store: the ID is unknown there, and its names aren't checked against Acme's store
        val warnings = warnings()
        assertThat(warnings).contains("No Cloudflare Secrets Store has the ID $STORE")
        assertThat(warnings.filter { it.contains("NOPE") || it.contains("NOT_SET") }).isEmpty()
    }

    fun testCompletionOfStoreIdSecretNameAndRequired() {
        cloudflare.stores[ACCOUNT]!!["7".repeat(32)] = "second_store"
        load()
        myFixture.configureByText("wrangler.toml", "[[secrets_store_secrets]]\nbinding = \"DB\"\nstore_id = \"<caret>\"\nsecret_name = \"x\"\n")
        myFixture.completeBasic()
        assertThat(myFixture.lookupElementStrings).containsExactlyInAnyOrder(STORE, "7".repeat(32))

        myFixture.configureByText("wrangler.toml", "[[secrets_store_secrets]]\nbinding = \"DB\"\nstore_id = \"$STORE\"\nsecret_name = \"<caret>\"\n")
        myFixture.completeBasic()
        assertThat(myFixture.lookupElementStrings).containsExactly("API_KEY", "DB_PASSWORD")

        myFixture.configureByText("wrangler.jsonc", "{\n  \"name\": \"api\",\n  // required secrets\n  \"secrets\": { \"required\": [\"<caret>\"] }\n}")
        myFixture.completeBasic()
        assertThat(myFixture.lookupElementStrings).containsExactlyInAnyOrder("SIGNING", "STRIPE_KEY")

        myFixture.configureByText("wrangler.jsonc", "{ \"secrets_store_secrets\": [ { \"store_id\": \"$STORE\", \"secret_name\": \"DB<caret>\" } ] }")
        myFixture.completeBasic()
        myFixture.checkResult("{ \"secrets_store_secrets\": [ { \"store_id\": \"$STORE\", \"secret_name\": \"DB_PASSWORD\" } ] }")
    }

    fun testNoCompletionWithoutConnection() {
        SecretsAppSettings.getInstance().setConnections(emptyList())
        load()
        myFixture.configureByText("wrangler.toml", "[[secrets_store_secrets]]\nstore_id = \"<caret>\"\n")
        assertThat(myFixture.completeBasic().orEmpty().map { it.lookupString }).doesNotContain(STORE)
    }

    fun testNavigationTargetsTheToolWindow() {
        load()
        myFixture.configureByText("wrangler.toml", toml.replace("secret_name = \"DB_PASSWORD\"", "secret_name = \"DB_PASS<caret>WORD\""))
        assertThat(target()).isEqualTo(SecretLocation(cf.id, ACCOUNT, "store:$STORE", "/", "DB_PASSWORD"))

        myFixture.configureByText("wrangler.toml", toml.replace("store_id = \"$STORE\"\nsecret_name = \"DB_PASSWORD\"", "store_id = \"5e5e<caret>${STORE.drop(4)}\"\nsecret_name = \"DB_PASSWORD\""))
        assertThat(target()).isEqualTo(SecretLocation(cf.id, ACCOUNT, "store:$STORE", "/", null))

        myFixture.configureByText("wrangler.jsonc", jsonc.replace("\"STRIPE_KEY\"", "\"STRIPE<caret>_KEY\""))
        assertThat(target()).isEqualTo(SecretLocation(cf.id, ACCOUNT, "worker:api", "/", "STRIPE_KEY"))

        myFixture.configureByText("wrangler.jsonc", jsonc.replace("\"name\": \"api\"", "\"name\": \"a<caret>pi\""))
        assertThat(target()).isEqualTo(SecretLocation(cf.id, ACCOUNT, "worker:api", "/", null))

        // A name the store doesn't have goes nowhere
        myFixture.configureByText("wrangler.jsonc", jsonc.replace("\"NOPE\"", "\"NO<caret>PE\""))
        assertThat(target()).isNull()
    }

    fun testGutterIconOnTheWorkerName() {
        load()
        myFixture.configureByText("wrangler.toml", toml)
        myFixture.doHighlighting()
        val marks = myFixture.findAllGutters().mapNotNull { it.tooltipText }
        assertThat(marks).anyMatch { it.startsWith("Worker api in Cloudflare (Acme): 2 secrets") }
        assertThat(marks).anyMatch { it.startsWith("Worker web in Cloudflare (Acme): no secrets") }
    }

    fun testSyncSourcesBesideTheWranglerFile() {
        myFixture.addFileToProject("app/.dev.vars", "A=1\n")
        myFixture.addFileToProject("app/.env.example", "A=\n")
        myFixture.addFileToProject("app/.env", "B=2\n")
        val wrangler = myFixture.addFileToProject("app/wrangler.toml", "name = \"api\"\n")
        assertThat(SyncToCloudflareFix.sources(project, wrangler.virtualFile).map { it.label }).containsExactly(".dev.vars", ".env")
    }

    fun testUntrustedNamesSendNoRequests() {
        load()
        val before = cloudflare.requests.size
        myFixture.configureByText(
            "wrangler.toml",
            "name = \"../../user/tokens\"\naccount_id = \"$ACCOUNT\"\n[secrets]\nrequired = [\"X\"]\n" +
                "[[secrets_store_secrets]]\nstore_id = \"../../../evil?x=1\"\nsecret_name = \"/../a\"\n",
        )
        warnings()
        myFixture.doHighlighting()
        // Nothing the file says is listed: no request at all (the snapshot is fresh)
        Thread.sleep(100)
        assertThat(cloudflare.requests.drop(before)).isEmpty()
    }

    private fun target(): SecretLocation? {
        val element = myFixture.file.findElementAt(myFixture.caretOffset)
        val targets = WranglerGotoDeclarationHandler().getGotoDeclarationTargets(element, myFixture.caretOffset, myFixture.editor)
        return (targets?.singleOrNull() as? ToolWindowTarget)?.location
    }
}
