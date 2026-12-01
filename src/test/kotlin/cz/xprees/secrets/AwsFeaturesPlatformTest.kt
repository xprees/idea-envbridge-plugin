package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.aws.AwsAuthMethods
import cz.xprees.secrets.aws.AwsMemory
import cz.xprees.secrets.aws.AwsSecretsManagerProvider
import cz.xprees.secrets.aws.AwsSso
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.ui.settings.ConnectionDialog
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy

/**
 * The AWS provider's name layouts, fewer requests (BatchGetSecretValue, values kept by version), descriptions, tags and
 * rotation, and the IAM Identity Center sign-in, against [MockAwsSecretsManager] and [MockAwsSso].
 */
class AwsFeaturesPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockAwsSecretsManager
    private lateinit var sso: MockAwsSso
    private val connections = mutableListOf<SecretConnection>()

    override fun setUp() {
        super.setUp()
        mock = MockAwsSecretsManager()
        sso = MockAwsSso()
        mock.put("myapp/dev", """{"DB_PASSWORD":"dev-pass","PORT":5432}""")
        mock.put("myapp/prod", """{"DB_PASSWORD":"prod-pass"}""")
        mock.put("myapp/stg", """{"DB_PASSWORD":"stg-pass"}""")
        // environment-first names, as some teams name them
        mock.put("dev/billing", """{"STRIPE_KEY":"sk-dev"}""")
        mock.put("prod/billing", """{"STRIPE_KEY":"sk-prod"}""")
        mock.put("acme/dev/web", """{"URL":"https://dev.acme"}""")
        AwsSso.endpointOverride = { _, _ -> sso.baseUrl }
        AwsSso.pollIntervalOverrideMs = 10
    }

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, AwsAuthMethods.SECRET_KEYS) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null; useProjectFile = true; restrictToBoundProject = true }
            SecretsService.getInstance().invalidate()
            AwsSso.endpointOverride = null
            AwsSso.pollIntervalOverrideMs = null
            AwsMemory.clock = System::currentTimeMillis
            mock.close()
            sso.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(options: Map<String, String> = emptyMap(), method: String = AwsAuthMethods.ACCESS_KEY): SecretConnection {
        val connection = SecretConnection(
            id = "aws-f-${System.nanoTime()}",
            providerId = AwsSecretsManagerProvider.ID,
            name = "AWS ${connections.size}",
            baseUrl = mock.baseUrl,
            authMethodId = method,
            options = mapOf(AwsAuthMethods.OPTION_REGION to mock.region) + options,
        )
        if (method == AwsAuthMethods.ACCESS_KEY) {
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_ACCESS_KEY_ID), "AKIAMOCKKEY000000001")
            CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_SECRET_ACCESS_KEY), "mock-secret-key/1")
        }
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private val browser = mutableListOf<String>()
    private val statuses = mutableListOf<String>()

    private val interaction = object : SignInInteraction {
        override fun openBrowser(url: String) {
            browser += url
        }

        override fun isCancelled(): Boolean = false

        override fun status(text: String) {
            statuses += text
        }
    }

    private fun failure(call: () -> Unit): SecretProviderException = try {
        call()
        error("no exception")
    } catch (e: SecretProviderException) {
        e
    }

    private fun bind(connection: SecretConnection, projectId: String, environment: String) {
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            this.projectId = projectId
            this.environment = environment
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
    }

    // ---- Name layout --------------------------------------------------------------------------------------------------

    fun `test an environment-first layout lists, reads, writes and creates by the template`() {
        val connection = connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{env}/{project}"))
        val projects = client(connection).listProjects()
        // myapp/dev reads as project dev, environment myapp under this layout; acme/dev/web as project dev/web
        assertThat(projects.first { it.id == "billing" }.environments.map { it.slug }).containsExactly("dev", "prod")
        assertThat(client(connection).listSecrets(SecretScope("billing", "prod")).single().value.reveal()).isEqualTo("sk-prod")

        SecretsService.getInstance().createSecret(connection, SecretScope("billing", "dev"), "WEBHOOK", SecretValue("wh"))
        assertThat(mock.current("dev/billing")).contains("\"WEBHOOK\":\"wh\"")
        SecretsService.getInstance().createEnvironment(connection, "billing", "qa", "qa")
        assertThat(mock.current("qa/billing")).isEqualTo("{}")
    }

    fun `test a layout with a fixed start filters on the server and hides other names with a note`() {
        val connection = connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "acme/{env}/{project}"))
        val projects = client(connection).listProjects()
        assertThat(projects.map { it.id }).containsExactly("web")
        val filter = mock.requests("ListSecrets").last().body.getAsJsonArray("Filters").single().asJsonObject
        assertThat(filter.getAsJsonArray("Values").single().asString).isEqualTo("acme/")
        assertThat(SecretProvider.byId(AwsSecretsManagerProvider.ID)!!.listingNote(connection)).isNull()

        // without the fixed start, names that don't match are counted
        val envFirst = connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{project}-{env}"))
        assertThat(client(envFirst).listProjects()).isEmpty()
        assertThat(SecretProvider.byId(AwsSecretsManagerProvider.ID)!!.listingNote(envFirst)).contains("6 secrets are not shown").contains("{project}-{env}")

        val clash = connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "acme/{env}/{project}", AwsAuthMethods.OPTION_NAME_PREFIX to "other/"))
        assertThat(failure { client(clash).listProjects() }.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(failure { client(connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{project}{env}"))).listProjects() }.message).contains("separator")
    }

    fun `test the name layout option is validated in the connection dialog`() {
        val option = AwsAuthMethods.ALL.first().options.first { it.key == AwsAuthMethods.OPTION_NAME_LAYOUT }
        assertThat(option.validate!!("{env}/{project}")).isNull()
        assertThat(option.validate!!("{env}")).contains("exactly once")
    }

    fun `test a reference names project and environment, whatever the layout`() {
        mock.put("dev/myapp", """{"DB_PASSWORD":"env-first-pass"}""")
        val resolver = LaunchSecretResolver.getInstance(project)
        val plan = resolver.plan(mapOf("DB_PASSWORD" to "aws-sm://myapp/dev#DB_PASSWORD", "SHORT" to "aws-sm://#DB_PASSWORD"))

        bind(connection(), "myapp", "dev")
        assertThat(resolver.resolve(plan).environment).containsEntry("DB_PASSWORD", "dev-pass").containsEntry("SHORT", "dev-pass")

        bind(connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{env}/{project}")), "myapp", "dev")
        assertThat(resolver.resolve(plan).environment).containsEntry("DB_PASSWORD", "env-first-pass").containsEntry("SHORT", "env-first-pass")
    }

    // ---- Fewer requests -------------------------------------------------------------------------------------------------

    fun `test a launch reads every secret it needs in one BatchGetSecretValue request`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "DEV" to "aws-sm://#DB_PASSWORD",
                    "PROD" to "aws-sm://myapp/prod#DB_PASSWORD",
                    "STG" to "aws-sm://myapp/stg#DB_PASSWORD",
                ),
            ),
        )
        assertThat(result.environment).containsEntry("DEV", "dev-pass").containsEntry("PROD", "prod-pass").containsEntry("STG", "stg-pass")
        // a secret that doesn't exist is reported by the batch, and the launch fails closed
        mock.requests.clear()
        assertThatThrownBy {
            resolver.resolve(resolver.plan(linkedMapOf("DEV" to "aws-sm://#DB_PASSWORD", "MISSING" to "aws-sm://myapp/nope#X")))
        }.isInstanceOf(SecretProviderException::class.java)
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)
    }

    fun `test the first launch batches, and reading ahead never serves a second launch`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val resolver = LaunchSecretResolver.getInstance(project)
        val plan = resolver.plan(linkedMapOf("DEV" to "aws-sm://#DB_PASSWORD", "PROD" to "aws-sm://myapp/prod#DB_PASSWORD"))
        assertThat(resolver.resolve(plan).environment).containsEntry("DEV", "dev-pass").containsEntry("PROD", "prod-pass")
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)
        assertThat(mock.requests("GetSecretValue")).isEmpty()

        // a change made right after is seen by the next launch: launches always read current values
        mock.write("myapp/prod", """{"DB_PASSWORD":"prod-new"}""")
        assertThat(resolver.resolve(plan).environment).containsEntry("PROD", "prod-new")
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(2)
    }

    fun `test a denied BatchGetSecretValue falls back to GetSecretValue and is not retried for a while`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        mock.denied += "BatchGetSecretValue"
        val resolver = LaunchSecretResolver.getInstance(project)
        val plan = resolver.plan(linkedMapOf("DEV" to "aws-sm://#DB_PASSWORD", "PROD" to "aws-sm://myapp/prod#DB_PASSWORD"))
        assertThat(resolver.resolve(plan).environment).containsEntry("DEV", "dev-pass").containsEntry("PROD", "prod-pass")
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)
        assertThat(mock.requests("GetSecretValue")).hasSize(2)

        resolver.resolve(plan)
        assertThat(mock.requests("BatchGetSecretValue")).describedAs("remembered").hasSize(1)

        // an hour later it is tried again
        val start = System.currentTimeMillis()
        AwsMemory.clock = { start + 61 * 60 * 1000L }
        mock.denied.clear()
        resolver.resolve(plan)
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(2)
    }

    fun `test per-secret errors of a batch are reported for that secret only`() {
        val connection = connection()
        mock.denied += "GetSecretValue:myapp/prod"
        client(connection).prefetch(listOf(SecretScope("myapp", "dev"), SecretScope("myapp", "prod")))
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev")).first().value.reveal()).isEqualTo("dev-pass")
        assertThat(mock.requests("GetSecretValue")).isEmpty()
        assertThat(failure { client(connection).listSecrets(SecretScope("myapp", "prod")) }.kind).isEqualTo(Kind.FORBIDDEN)
    }

    fun `test browsing re-reads only secrets whose version changed since they were read`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        service.projects(connection, fresh = true)
        // the keys index reads every environment of the bound project: one batch for all three
        listOf("dev", "prod", "stg").forEach { service.secrets(connection, SecretScope("myapp", it)) }
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)
        assertThat(mock.requests("BatchGetSecretValue").single().body.getAsJsonArray("SecretIdList").map { it.asString })
            .containsExactlyInAnyOrder("myapp/dev", "myapp/prod", "myapp/stg")
        assertThat(mock.requests("GetSecretValue")).isEmpty()

        // the shared cache expires; a new listing shows only prod changed
        mock.write("myapp/prod", """{"DB_PASSWORD":"prod-new"}""")
        service.invalidate(connection.id)
        mock.requests.clear()
        service.projects(connection, fresh = true)
        val values = listOf("dev", "prod", "stg").associateWith { service.secrets(connection, SecretScope("myapp", it)).single { e -> e.key == "DB_PASSWORD" }.value.reveal() }
        assertThat(values).containsEntry("prod", "prod-new").containsEntry("dev", "dev-pass")
        // invalidate() also forgets the values read: everything is read again, in one batch
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)

        // without invalidating, only the changed secret is read
        mock.write("myapp/stg", """{"DB_PASSWORD":"stg-new"}""")
        mock.requests.clear()
        client(connection).listProjects()
        val again = listOf("dev", "prod", "stg").associateWith { client(connection).listSecrets(SecretScope("myapp", it), fresh = false).single { e -> e.key == "DB_PASSWORD" }.value.reveal() }
        assertThat(again).containsEntry("stg", "stg-new").containsEntry("prod", "prod-new").containsEntry("dev", "dev-pass")
        assertThat(mock.requests("BatchGetSecretValue") + mock.requests("GetSecretValue")).hasSize(1)
        assertThat(mock.requests.first { it.action == "GetSecretValue" || it.action == "BatchGetSecretValue" }.rawBody).contains("myapp/stg").doesNotContain("myapp/dev")

        // current values asked for: always a request
        client(connection).listSecrets(SecretScope("myapp", "dev"), fresh = true)
        assertThat(mock.requests("GetSecretValue").last().body.get("SecretId").asString).isEqualTo("myapp/dev")
    }

    fun `test LastChangedDate detects changes where the listing has no version IDs`() {
        mock.listWithoutVersions = true
        val connection = connection()
        client(connection).listProjects()
        client(connection).listSecrets(SecretScope("myapp", "dev"), fresh = false)
        mock.requests.clear()
        client(connection).listSecrets(SecretScope("myapp", "dev"), fresh = false)
        assertThat(mock.requests).isEmpty()

        mock.write("myapp/dev", """{"DB_PASSWORD":"changed"}""")
        client(connection).listProjects()
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev"), fresh = false).single().value.reveal()).isEqualTo("changed")
    }

    fun `test the keys index works from the batch`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val snapshot = KeysIndex.getInstance(project).refreshNow()!!
        assertThat(snapshot.environments.keys).containsExactlyInAnyOrder("dev", "prod", "stg")
        assertThat(snapshot.coverage("PORT")).containsExactly("dev")
        assertThat(mock.requests("GetSecretValue").size + mock.requests("BatchGetSecretValue").size).isLessThanOrEqualTo(2)
    }

    // ---- Pinned versions ------------------------------------------------------------------------------------------------

    fun `test a reference pinned to AWSPREVIOUS or a version ID reads that version, cached apart from the current one`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val firstVersion = mock.secrets.getValue("myapp/dev").current().first
        mock.write("myapp/dev", """{"DB_PASSWORD":"new-pass","PORT":5432}""")
        val resolver = LaunchSecretResolver.getInstance(project)
        val plan = resolver.plan(
            linkedMapOf(
                "NOW" to "aws-sm://#DB_PASSWORD",
                "BEFORE" to "aws-sm://#DB_PASSWORD?versionStage=AWSPREVIOUS",
                "BY_ID" to "aws-sm://myapp/dev#DB_PASSWORD?versionId=$firstVersion",
                "EXPLICIT_CURRENT" to "aws-sm://myapp/dev#DB_PASSWORD?versionStage=AWSCURRENT",
                "PROD" to "aws-sm://myapp/prod#DB_PASSWORD",
            ),
        )
        mock.requests.clear()
        val result = resolver.resolve(plan)
        assertThat(result.environment)
            .containsEntry("NOW", "new-pass").containsEntry("BEFORE", "dev-pass").containsEntry("BY_ID", "dev-pass")
            .containsEntry("EXPLICIT_CURRENT", "new-pass").containsEntry("PROD", "prod-pass")
        // the current secrets in one batch; each pinned version with its own GetSecretValue naming it
        assertThat(mock.requests("BatchGetSecretValue").single().body.getAsJsonArray("SecretIdList").map { it.asString })
            .containsExactlyInAnyOrder("myapp/dev", "myapp/prod")
        val pinned = mock.requests("GetSecretValue").map { it.body }
        assertThat(pinned.mapNotNull { it.get("VersionStage")?.asString }).containsExactly("AWSPREVIOUS")
        assertThat(pinned.mapNotNull { it.get("VersionId")?.asString }).containsExactly(firstVersion)
        assertThat(pinned).allMatch { !(it.has("VersionStage") && it.has("VersionId")) }

        // browsing caches: the previous version and the current one never answer for each other
        val service = SecretsService.getInstance()
        val current = SecretScope("myapp", "dev")
        val previous = SecretScope("myapp", "dev", version = "versionStage=AWSPREVIOUS")
        assertThat(service.secrets(connection, current).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("new-pass")
        assertThat(service.secrets(connection, previous).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("dev-pass")
        assertThat(service.secrets(connection, current).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("new-pass")
        // the provider's own memory doesn't mix them either (read with fresh = false, as browsing does)
        val client = client(connection)
        client.listProjects()
        assertThat(client.listSecrets(previous, fresh = false).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("dev-pass")
        assertThat(client.listSecrets(current, fresh = false).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("new-pass")
        assertThat(client.listSecrets(previous, fresh = false).first { it.key == "DB_PASSWORD" }.value.reveal()).isEqualTo("dev-pass")

        // a label no version has
        val missing = failure { client.listSecrets(SecretScope("myapp", "dev", version = "versionStage=NOPE")) }
        assertThat(missing.kind).isEqualTo(Kind.NOT_FOUND)
        assertThat(missing.message).contains("the version labelled NOPE of myapp/dev")
    }

    fun `test pinning both a label and an ID is a configuration error, and pinned versions are never written`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val resolver = LaunchSecretResolver.getInstance(project)
        val both = failure { resolver.resolve(resolver.plan(mapOf("X" to "aws-sm://#DB_PASSWORD?versionStage=AWSPREVIOUS&versionId=abc"))) }
        assertThat(both.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(both.message).contains("X:").contains("can't be combined")

        mock.write("myapp/dev", """{"DB_PASSWORD":"new-pass"}""")
        mock.requests.clear()
        val previous = SecretScope("myapp", "dev", version = "versionStage=AWSPREVIOUS")
        val service = SecretsService.getInstance()
        for (write in listOf<() -> Unit>(
            { service.updateSecret(connection, previous, "DB_PASSWORD", SecretValue("x")) },
            { service.createSecret(connection, previous, "NEW", SecretValue("x")) },
            { service.deleteSecrets(connection, previous, listOf("DB_PASSWORD")) },
            { service.copySecrets(connection, previous, emptyList(), SecretScope("myapp", "prod")) },
            { service.moveSecrets(connection, SecretScope("myapp", "prod"), emptyList(), previous, false) },
        )) {
            val refused = failure(write)
            assertThat(refused.kind).isEqualTo(Kind.CONFIGURATION)
            assertThat(refused.message).contains("pinned")
        }
        // the client refuses on its own as well
        val direct = failure { client(connection).updateSecret(previous, "DB_PASSWORD", SecretValue("x")) }
        assertThat(direct.message).contains("the version labelled AWSPREVIOUS").contains("only reads")
        assertThat(mock.requests.map { it.action }).doesNotContain("PutSecretValue", "UpdateSecretVersionStage", "CreateSecret")
        assertThat(mock.current("myapp/dev")).isEqualTo("""{"DB_PASSWORD":"new-pass"}""")
    }

    fun `test the editor treats a pinned reference as unknown, not missing`() {
        val connection = connection()
        bind(connection, "myapp", "dev")
        val snapshot = KeysIndex.getInstance(project).refreshNow()!!
        fun resolved(text: String) = cz.xprees.secrets.core.resolve.EnvReferences.find(text, cz.xprees.secrets.editor.EditorReferences.schemes()).single()
            .let { cz.xprees.secrets.editor.EditorReferences.resolve(project, it, snapshot)!! }
        assertThat(resolved("aws-sm://#DB_PASSWORD").info).isNotNull()
        // only current keys are indexed: a key that existed only in an older version isn't reported missing
        val pinned = resolved("aws-sm://#OLD_KEY?versionStage=AWSPREVIOUS")
        assertThat(pinned.indexed).isFalse()
        assertThat(pinned.info).isNull()
        assertThat(resolved("aws-sm://#OLD_KEY").let { it.indexed && it.info == null }).isTrue()
    }

    // ---- Binary secrets -------------------------------------------------------------------------------------------------

    fun `test a binary secret is read as UTF-8 text when it is valid UTF-8, and never written`() {
        mock.put("myapp/bin", null, """{"TOKEN":"čaj-☕","N":1}""".toByteArray(Charsets.UTF_8))
        mock.put("myapp/cert", null, "-----BEGIN-----\nabc\n".toByteArray(Charsets.UTF_8))
        mock.put("myapp/raw", null, byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x00))
        val connection = connection()
        val client = client(connection)
        val bin = client.listSecrets(SecretScope("myapp", "bin"))
        assertThat(bin.map { it.key to it.value.reveal() }).containsExactly("TOKEN" to "čaj-☕", "N" to "1")
        assertThat(bin.first { it.key == "N" }.jsonValue).isTrue()
        // a JSON null reads as an empty value, as before, marked as JSON (so varlock's whole-secret JSON keeps it null)
        mock.put("myapp/nulls", """{"NONE":null,"EMPTY":""}""")
        val nulls = client.listSecrets(SecretScope("myapp", "nulls")).associateBy { it.key }
        assertThat(nulls.getValue("NONE").value.reveal()).isEmpty()
        assertThat(nulls.getValue("NONE").jsonValue).isTrue()
        assertThat(nulls.getValue("EMPTY").jsonValue).isFalse()
        assertThat(client.listSecrets(SecretScope("myapp", "cert")).single().let { it.key to it.value.reveal() }).isEqualTo("cert" to "-----BEGIN-----\nabc\n")
        val raw = failure { client.listSecrets(SecretScope("myapp", "raw")) }
        assertThat(raw.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(raw.message).isEqualTo("myapp/raw holds a binary value (SecretBinary), which EnvBridge doesn't read")

        // read in a batch as well
        bind(connection, "myapp", "bin")
        val resolver = LaunchSecretResolver.getInstance(project)
        mock.requests.clear()
        val result = resolver.resolve(resolver.plan(linkedMapOf("TOKEN" to "aws-sm://#TOKEN", "CERT" to "aws-sm://myapp/cert#cert")))
        assertThat(result.environment).containsEntry("TOKEN", "čaj-☕").containsEntry("CERT", "-----BEGIN-----\nabc\n")
        assertThat(mock.requests("BatchGetSecretValue")).hasSize(1)

        // writes leave binary secrets as they are
        val update = failure { SecretsService.getInstance().updateSecret(connection, SecretScope("myapp", "bin"), "TOKEN", SecretValue("x")) }
        assertThat(update.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(update.message).contains("binary").contains("doesn't change it")
        assertThat(failure { SecretsService.getInstance().createSecret(connection, SecretScope("myapp", "raw"), "K", SecretValue("x")) }.message)
            .contains("which EnvBridge doesn't read")
        assertThat(mock.requests("PutSecretValue")).isEmpty()
        assertThat(mock.secrets.getValue("myapp/bin").current().second.string).isNull()
    }

    // ---- Descriptions, tags, rotation ------------------------------------------------------------------------------------

    fun `test descriptions are the keys' comments, and editing one changes the secret's description without a new version`() {
        val connection = connection()
        mock.secrets.getValue("myapp/dev").description = "Main app, development"
        mock.secrets.getValue("myapp/dev").tags = mapOf("team" to "core", "cost-center" to "42")
        val environments = client(connection).listProjects().first { it.id == "myapp" }.environments
        val dev = environments.first { it.slug == "dev" }
        assertThat(dev.metadata!!.description).isEqualTo("Main app, development")
        assertThat(dev.metadata!!.tags).containsEntry("team", "core").containsEntry("cost-center", "42")
        assertThat(dev.metadata!!.rotation).isNull()
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev")).map { it.comment }).containsOnly("Main app, development")

        val versions = mock.secrets.getValue("myapp/dev").versions.size
        SecretsService.getInstance().updateSecret(connection, SecretScope("myapp", "dev"), "PORT", SecretValue("5432"), comment = "Shared by every key")
        val update = mock.requests("UpdateSecret").single().body
        assertThat(update.get("Description").asString).isEqualTo("Shared by every key")
        assertThat(update.has("SecretString")).isFalse()
        assertThat(mock.secrets.getValue("myapp/dev").versions).hasSize(versions)
        assertThat(mock.requests("PutSecretValue")).isEmpty()
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev")).map { it.comment }).containsOnly("Shared by every key")
    }

    fun `test a new key's comment becomes the description only of a new secret or one without a description`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        service.createSecret(connection, SecretScope("myapp", "qa"), "A", SecretValue("1"), "QA config")
        assertThat(mock.secrets.getValue("myapp/qa").description).isEqualTo("QA config")
        service.createSecret(connection, SecretScope("myapp", "qa"), "B", SecretValue("2"), "Something else")
        assertThat(mock.secrets.getValue("myapp/qa").description).isEqualTo("QA config")
        service.createSecret(connection, SecretScope("myapp", "dev"), "C", SecretValue("3"), "Dev config")
        assertThat(mock.secrets.getValue("myapp/dev").description).isEqualTo("Dev config")
    }

    fun `test rotation info is shown and Rotate Now calls RotateSecret only where rotation is on`() {
        val connection = connection()
        val secret = mock.secrets.getValue("myapp/prod")
        secret.rotationEnabled = true
        secret.lastRotated = 1_767_225_600 // 2026-01-01T00:00:00Z
        secret.nextRotation = 1_769_904_000
        mock.rotatedValue = """{"DB_PASSWORD":"rotated"}"""
        val prod = client(connection).listProjects().first { it.id == "myapp" }.environments.first { it.slug == "prod" }
        val rotation = prod.metadata!!.rotation!!
        assertThat(rotation.enabled).isTrue()
        assertThat(rotation.lastRotated.toString()).isEqualTo("2026-01-01T00:00:00Z")
        assertThat(rotation.nextRotation).isNotNull()

        val service = SecretsService.getInstance()
        service.rotateSecret(connection, SecretScope("myapp", "prod"))
        assertThat(mock.requests("RotateSecret").single().body.get("SecretId").asString).isEqualTo("myapp/prod")
        assertThat(mock.requests("RotateSecret").single().body.get("ClientRequestToken").asString).isNotBlank()
        assertThat(client(connection).listSecrets(SecretScope("myapp", "prod")).single().value.reveal()).isEqualTo("rotated")

        // not on: refused before calling AWS (and AWS refuses too when it wasn't listed)
        assertThat(failure { service.rotateSecret(connection, SecretScope("myapp", "dev")) }.message).contains("Rotation isn't turned on")
        assertThat(mock.requests("RotateSecret")).hasSize(1)

        SecretsAppSettings.getInstance().state.readOnly = true
        assertThat(failure { service.rotateSecret(connection, SecretScope("myapp", "prod")) }.message).contains("Read-only")
        assertThat(mock.requests("RotateSecret")).hasSize(1)
    }

    fun `test a rotation that finishes during a write makes the write fail as changed meanwhile`() {
        val connection = connection()
        mock.changeMeanwhile = "myapp/dev" to """{"DB_PASSWORD":"rotated","PORT":5432}"""
        val conflict = failure { SecretsService.getInstance().updateSecret(connection, SecretScope("myapp", "dev"), "PORT", SecretValue("1")) }
        assertThat(conflict.message).contains("changed meanwhile")
    }

    // ---- IAM Identity Center ----------------------------------------------------------------------------------------------

    private fun ssoConnection(account: String? = "123456789012", role: String? = "Developer") = connection(
        buildMap {
            put(AwsAuthMethods.OPTION_SSO_START_URL, "https://my-company.awsapps.com/start")
            put(AwsAuthMethods.OPTION_SSO_REGION, "eu-central-1")
            account?.let { put(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, it) }
            role?.let { put(AwsAuthMethods.OPTION_SSO_ROLE_NAME, it) }
        },
        method = AwsAuthMethods.SSO,
    )

    fun `test IAM Identity Center sign-in follows the device flow and keeps tokens only in the password storage`() {
        sso.slowDownFirst = true
        sso.pendingPolls = 2
        val connection = ssoConnection()
        val client = client(connection)
        assertThat(client.hasCredentials()).isFalse()
        assertThat(failure { client.listProjects() }.kind).isEqualTo(Kind.AUTH_REQUIRED)

        val account = client.signIn(interaction)
        assertThat(account).isEqualTo("ASIA…0001 (IAM Identity Center, Developer @ 123456789012, eu-west-1)")
        assertThat(browser).containsExactly("https://device.sso.example/?user_code=ABCD-EFGH")
        assertThat(statuses).anyMatch { it.contains("ABCD-EFGH") }
        val register = sso.requests("/client/register").single().body
        assertThat(register).contains("\"clientType\":\"public\"").contains("sso:account:access")
        assertThat(sso.requests("/device_authorization").single().body).contains("https://my-company.awsapps.com/start")
        // slow_down, two pending, then the token
        assertThat(sso.requests("/token")).hasSize(4)
        assertThat(sso.requests("/token").first().body).contains("urn:ietf:params:oauth:grant-type:device_code")
        val credentials = sso.requests("/federation/credentials").single()
        assertThat(credentials.query).isEqualTo("account_id=123456789012&role_name=Developer")
        assertThat(credentials.bearer).startsWith("access-")

        // the session (tokens and client registration) is in the password storage only; never in a URL
        val stored = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)!!
        assertThat(stored).contains(credentials.bearer!!).contains(sso.clientSecret).contains("refresh-")
        assertThat(connection.options.values).noneMatch { it.contains("access-") }
        assertThat(sso.requests).allMatch { it.query == null || !it.query.contains("access-") }

        // Secrets Manager is called with the role credentials (kept in memory: no second GetRoleCredentials)
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev")).first().value.reveal()).isEqualTo("dev-pass")
        assertThat(mock.requests.last().securityToken).isEqualTo("mock-session-token")
        assertThat(sso.requests("/federation/credentials")).hasSize(1)

        // sign-out logs out and forgets everything
        client(connection).signOut()
        assertThat(sso.requests("/logout").single().bearer).isEqualTo(credentials.bearer)
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(client(connection).hasCredentials()).isFalse()
        assertThat(failure { client(connection).listProjects() }.kind).isEqualTo(Kind.AUTH_REQUIRED)
    }

    fun `test the single account and role are picked, and several ask for a choice`() {
        val picked = ssoConnection(account = null, role = null)
        assertThat(client(picked).signIn(interaction)).contains("Developer @ 123456789012")

        sso.accounts["210987654321"] = "Prod account"
        val several = ssoConnection(account = null, role = null)
        val choose = failure { client(several).signIn(interaction) }
        assertThat(choose.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(choose.message).contains("123456789012 (Dev account)").contains("210987654321 (Prod account)")
    }

    /** Picks the row containing [account] / [role] (null: cancels) and records the rows it was offered. */
    private inner class Choosing(private val account: String?, private val role: String?) : SignInInteraction by interaction {
        val offered = mutableListOf<List<String>>()

        override val canChoose: Boolean get() = true

        override fun <T : Any> choose(title: String, items: List<T>, text: (T) -> String, selected: T?): T? {
            offered += items.map(text)
            val wanted = (if (offered.size == 1) account else role) ?: return null
            return items.first { text(it).contains(wanted) }
        }
    }

    private fun options(connection: SecretConnection) = SecretsAppSettings.getInstance().connection(connection.id)!!.options

    fun `test several accounts and roles are chosen at sign-in, from every page, and the choice is remembered`() {
        sso.pageSize = 1
        sso.accounts["210987654321"] = "Prod account"
        sso.accounts["333333333333"] = "Sandbox"
        sso.roles["210987654321"] = listOf("Developer", "ReadOnly")
        val connection = ssoConnection(account = null, role = null)
        val choosing = Choosing("Prod account", "ReadOnly")

        assertThat(client(connection).signIn(choosing)).contains("ReadOnly @ 210987654321")
        assertThat(choosing.offered[0]).containsExactly(
            "Dev account · 123456789012 · a@example.test", "Prod account · 210987654321 · a@example.test", "Sandbox · 333333333333 · a@example.test",
        )
        assertThat(choosing.offered[1]).containsExactly("Developer", "ReadOnly")
        assertThat(sso.requests("/assignment/accounts")).hasSize(3)
        assertThat(sso.requests("/assignment/accounts").last().query).contains("next_token=page-2")
        assertThat(sso.requests("/assignment/accounts")).allMatch { it.bearer!!.startsWith("access-") && !it.query.orEmpty().contains("access-") }
        assertThat(sso.requests("/federation/credentials").single().query).isEqualTo("account_id=210987654321&role_name=ReadOnly")

        // remembered in the settings (account and role only, never a token), so the next sign-in doesn't ask
        val saved = options(connection)
        assertThat(saved).containsEntry(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, "210987654321").containsEntry(AwsAuthMethods.OPTION_SSO_ROLE_NAME, "ReadOnly")
        assertThat(saved.values).noneMatch { it.contains("access-") || it.contains("refresh-") || it.contains(sso.clientSecret) }
        val again = Choosing(null, null)
        val updated = SecretsAppSettings.getInstance().connection(connection.id)!!
        assertThat(client(updated).signIn(again)).contains("ReadOnly @ 210987654321")
        assertThat(again.offered).isEmpty()
    }

    fun `test cancelling the choice at sign-in changes nothing`() {
        sso.accounts["210987654321"] = "Prod account"
        val connection = ssoConnection(account = null, role = null)
        assertThat(failure { client(connection).signIn(Choosing(null, null)) }.kind).isEqualTo(Kind.CANCELLED)
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(options(connection)).doesNotContainKeys(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, AwsAuthMethods.OPTION_SSO_ROLE_NAME)
    }

    fun `test Choose in the connection dialog reuses the stored token, or signs in when there is none`() {
        sso.accounts["210987654321"] = "Prod account"
        sso.roles["210987654321"] = listOf("Admin", "Developer")
        val chooser = AwsAuthMethods.ALL.first { it.id == AwsAuthMethods.SSO }.chooser!!
        assertThat(chooser.keys).containsExactly(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, AwsAuthMethods.OPTION_SSO_ROLE_NAME)

        // signed in already: no new browser sign-in
        val connection = ssoConnection()
        client(connection).signIn(interaction)
        val registrations = sso.requests("/client/register").size
        val choosing = Choosing("210987654321", "Admin")
        val reused = chooser.choose(connection, choosing)!!
        assertThat(reused.values).isEqualTo(mapOf(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID to "210987654321", AwsAuthMethods.OPTION_SSO_ROLE_NAME to "Admin"))
        assertThat(reused.pendingSession).isNull()
        assertThat(sso.requests("/client/register")).hasSize(registrations)
        // nothing is saved: the dialog fills its fields
        assertThat(options(connection)).containsEntry(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, "123456789012")
        // cancelling returns nothing
        assertThat(chooser.choose(connection, Choosing(null, null))).isNull()

        // the switched account and role are used with the same session (the role credentials in memory aren't reused)
        val switched = connection.copy(options = connection.options + mapOf(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID to "210987654321", AwsAuthMethods.OPTION_SSO_ROLE_NAME to "Admin"))
        client(switched).listSecrets(SecretScope("myapp", "dev"))
        assertThat(sso.requests("/federation/credentials").last().query).isEqualTo("account_id=210987654321&role_name=Admin")

        // not signed in: the browser sign-in runs; its session is stored only when the dialog is confirmed (new connection:
        // signed in right away, so no "Sign in now?")
        val fresh = ssoConnection(account = null, role = null)
        browser.clear()
        val signedIn = chooser.choose(fresh, Choosing("Dev account", null))!!
        assertThat(signedIn.values).containsEntry(AwsAuthMethods.OPTION_SSO_ROLE_NAME, "Developer")
        assertThat(browser).hasSize(1)
        assertThat(CredentialVault.get(fresh.id, CredentialVault.SLOT_SESSION)).isNull()
        assertThat(signedIn.toString()).doesNotContain("access-").doesNotContain("refresh-")
        assertThat(ConnectionDialog.applySession(signedIn.pendingSession, stale = false) { error("nothing to remove") }).isTrue()
        assertThat(client(fresh).hasCredentials()).isTrue()
        val saved = fresh.copy(options = fresh.options + signedIn.values)
        client(saved).listSecrets(SecretScope("myapp", "stg"))
        assertThat(sso.requests("/federation/credentials").last().query).isEqualTo("account_id=123456789012&role_name=Developer")
    }

    fun `test Choose for a changed start URL then Cancel leaves the stored session as it was`() {
        val connection = ssoConnection()
        client(connection).signIn(interaction)
        val before = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)
        val chooser = AwsAuthMethods.ALL.first { it.id == AwsAuthMethods.SSO }.chooser!!

        // the edited fields name another start URL: the stored token doesn't belong to it, so the browser sign-in runs
        val edited = connection.copy(options = connection.options + (AwsAuthMethods.OPTION_SSO_START_URL to "https://other.awsapps.com/start"))
        browser.clear()
        val choice = chooser.choose(edited, Choosing(null, null))!!
        assertThat(browser).hasSize(1)
        assertThat(choice.pendingSession).isNotNull()
        // Cancel = the pending session is dropped: the stored one is untouched and still works
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isEqualTo(before)
        assertThat(client(connection).listSecrets(SecretScope("myapp", "dev")).first().value.reveal()).isEqualTo("dev-pass")

        // OK = stored (for the new start URL)
        ConnectionDialog.applySession(choice.pendingSession, stale = true) { error("a pending session replaces the old one") }
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).isNotEqualTo(before).contains("https://other.awsapps.com/start")
    }

    fun `test denied and expired device codes end the sign-in`() {
        sso.pollError = "access_denied"
        assertThat(failure { client(ssoConnection()).signIn(interaction) }.message).contains("denied")
        sso.pollError = "expired_token"
        assertThat(failure { client(ssoConnection()).signIn(interaction) }.message).contains("expired")
    }

    fun `test role credentials are fetched again before they expire, and the token is renewed with the refresh token`() {
        sso.credentialsLifetimeMs = 60_000 // inside the five-minute margin: fetched again every time
        val connection = ssoConnection()
        client(connection).signIn(interaction)
        client(connection).listSecrets(SecretScope("myapp", "dev"))
        assertThat(sso.requests("/federation/credentials")).hasSize(2)

        // the access token stops working: renewed once with the refresh token
        sso.revokeAccessTokens()
        assertThat(client(connection).listSecrets(SecretScope("myapp", "prod")).single().value.reveal()).isEqualTo("prod-pass")
        assertThat(sso.requests("/token").last().body).contains("\"grantType\":\"refresh_token\"")
        assertThat(CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)).contains(sso.requests("/federation/credentials").last().bearer!!)

        // and when the refresh token is refused too: sign in again
        sso.revokeAccessTokens()
        sso.refreshAccepted = false
        val expired = failure { client(connection).listSecrets(SecretScope("myapp", "stg")) }
        assertThat(expired.kind).isEqualTo(Kind.AUTH_REQUIRED)
        assertThat(expired.message).contains("sign in again").doesNotContain("access-").doesNotContain("refresh-")
    }

    fun `test the SSO options are validated`() {
        val method = AwsAuthMethods.ALL.first { it.id == AwsAuthMethods.SSO }
        fun problem(key: String, value: String) = method.options.first { it.key == key }.validate?.invoke(value)
        assertThat(problem(AwsAuthMethods.OPTION_SSO_START_URL, "http://my.awsapps.com/start")).isNotNull()
        assertThat(problem(AwsAuthMethods.OPTION_SSO_START_URL, "https://my.awsapps.com/start")).isNull()
        assertThat(problem(AwsAuthMethods.OPTION_SSO_REGION, "Frankfurt")).isNotNull()
        assertThat(problem(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, "1234")).isNotNull()
        assertThat(problem(AwsAuthMethods.OPTION_SSO_ACCOUNT_ID, "123456789012")).isNull()
        assertThat(method.setupLinks.map { it.url("x") }).contains("https://console.aws.amazon.com/singlesignon/home")
    }
}
