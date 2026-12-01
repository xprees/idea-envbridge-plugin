package cz.xprees.secrets.integration

import com.google.gson.JsonParser
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.aws.AwsApi
import cz.xprees.secrets.aws.AwsAuthMethods
import cz.xprees.secrets.aws.AwsHttp
import cz.xprees.secrets.aws.AwsKeys
import cz.xprees.secrets.aws.AwsSecretsManagerProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.util.UUID

/**
 * The AWS Secrets Manager provider against LocalStack (`scripts/integration/start.sh` starts it with Secrets Manager only;
 * `setup.sh` seeds `envbridge-it/dev` (with a description and tags), `envbridge-it/prod`, the plain-string
 * `envbridge-it-plain/TOKEN` and the environment-first `dev/envbridge-it-ef`, `prod/envbridge-it-ef`): listing, reading,
 * launches resolving `aws-sm://` references, name layouts, `BatchGetSecretValue`, descriptions and tags, and writes, including
 * the check-and-set against LocalStack's implementation of `UpdateSecretVersionStage`. Writes go to secrets under a fresh
 * `envbridge-rw/run-…` prefix. LocalStack doesn't enforce IAM, so the fallback for a denied `BatchGetSecretValue` is covered by
 * the mock only; `RotateSecret` needs a rotation Lambda, so only its refusal is checked here. References pinned with
 * `?versionStage=` / `?versionId=` and binary secrets (`SecretBinary`) are checked against secrets the tests create.
 */
class AwsIntegrationTest : BasePlatformTestCase() {
    private val endpoint get() = IntegrationEnv.require("ENVBRIDGE_IT_AWS_ENDPOINT")
    private val region get() = IntegrationEnv.require("ENVBRIDGE_IT_AWS_REGION")
    private val connections = mutableListOf<SecretConnection>()

    override fun tearDown() {
        try {
            connections.forEach { CredentialVault.removeAll(it.id, AwsAuthMethods.SECRET_KEYS) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null }
            SecretsService.getInstance().invalidate()
        } finally {
            super.tearDown()
        }
    }

    private fun keys() = AwsKeys(IntegrationEnv.require("ENVBRIDGE_IT_AWS_ACCESS_KEY_ID"), IntegrationEnv.require("ENVBRIDGE_IT_AWS_SECRET_ACCESS_KEY"))

    private fun connection(options: Map<String, String> = emptyMap()): SecretConnection {
        val connection = SecretConnection(
            id = "it-aws-${System.nanoTime()}",
            providerId = AwsSecretsManagerProvider.ID,
            name = "LocalStack ${connections.size}",
            baseUrl = endpoint,
            authMethodId = AwsAuthMethods.ACCESS_KEY,
            options = mapOf(AwsAuthMethods.OPTION_REGION to region) + options,
        )
        val keys = keys()
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_ACCESS_KEY_ID), keys.accessKeyId)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_SECRET_ACCESS_KEY), keys.secretAccessKey)
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private fun client(connection: SecretConnection) = SecretsService.getInstance().client(connection)

    private val interaction = object : SignInInteraction {
        override fun openBrowser(url: String) = Unit
        override fun isCancelled(): Boolean = false
    }

    private val api get() = AwsApi(AwsHttp(endpoint, region))

    private fun current(name: String) = api.getSecretValue(keys(), name)

    private fun fields(name: String) = JsonParser.parseString(current(name).string!!).asJsonObject

    fun `test lists prefixes, environments and keys, JSON and plain strings`() {
        val client = client(connection())
        assertThat(client.signIn(interaction)).contains(region)
        val projects = client.listProjects()
        assertThat(projects.first { it.id == "envbridge-it" }.environments.map { it.slug }).contains("dev", "prod")
        assertThat(projects.first { it.id == "envbridge-it-plain" }.environments.map { it.slug }).contains("TOKEN")

        val dev = client.listSecrets(SecretScope("envbridge-it", "dev")).associate { it.key to it.value.reveal() }
        assertThat(dev).containsEntry("DB_PASSWORD", "dev-db-pass").containsEntry("API_KEY", "dev-api-key").containsEntry("PORT", "5432")
        val token = client.listSecrets(SecretScope("envbridge-it-plain", "TOKEN")).single()
        assertThat(token.key).isEqualTo("TOKEN")
        assertThat(token.value.reveal()).isEqualTo("plain-token")

        val missing = runCatching { client.listSecrets(SecretScope("envbridge-it", "missing")) }.exceptionOrNull() as SecretProviderException
        assertThat(missing.kind).isEqualTo(Kind.NOT_FOUND)
    }

    fun `test launches resolve aws-sm references`() {
        val connection = connection()
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = "envbridge-it"
            environment = "dev"
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "DB_PASSWORD" to "aws-sm://#DB_PASSWORD",
                    "PROD_PASSWORD" to "aws-sm://envbridge-it/prod#DB_PASSWORD",
                    "ALL" to "aws-sm://envbridge-it/dev#*",
                    "TOKEN" to "aws-sm://envbridge-it-plain/TOKEN#TOKEN",
                ),
            ),
        )
        assertThat(result.environment)
            .containsEntry("DB_PASSWORD", "dev-db-pass")
            .containsEntry("PROD_PASSWORD", "prod-db-pass")
            .containsEntry("API_KEY", "dev-api-key")
            .containsEntry("PORT", "5432")
            .containsEntry("TOKEN", "plain-token")
            .doesNotContainKey("ALL")
        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("X" to "aws-sm://envbridge-it/dev#MISSING"))) }.isInstanceOf(SecretProviderException::class.java)
    }

    fun `test keys are created, renamed, moved, copied and deleted`() {
        val connection = connection()
        val service = SecretsService.getInstance()
        val prefix = "envbridge-rw/run-${System.nanoTime()}"
        val created = service.createEnvironment(connection, prefix, "Development", "dev")
        assertThat(created.slug).isEqualTo("dev")
        val dev = SecretScope(prefix, "dev")
        val stg = SecretScope(prefix, "stg")

        service.createSecret(connection, dev, "TOKEN", SecretValue("t1"))
        service.createSecret(connection, dev, "URL", SecretValue("https://example.test"))
        service.updateSecret(connection, dev, "TOKEN", SecretValue("t2"))
        assertThat(client(connection).listSecrets(dev).associate { it.key to it.value.reveal() })
            .containsExactlyEntriesOf(linkedMapOf("TOKEN" to "t2", "URL" to "https://example.test"))
        assertThatThrownBy { service.createSecret(connection, dev, "TOKEN", SecretValue("x")) }.hasMessageContaining("already has a key TOKEN")

        service.updateSecret(connection, dev, "TOKEN", SecretValue("t2"), null, "API_TOKEN")
        assertThat(fields("$prefix/dev").keySet()).containsExactly("API_TOKEN", "URL")
        assertThatThrownBy { service.updateSecret(connection, dev, "API_TOKEN", SecretValue("x"), null, "URL") }.hasMessageContaining("already has a key URL")

        // moving into an environment that doesn't exist yet creates its secret
        val moved = service.moveSecrets(connection, dev, client(connection).listSecrets(dev).filter { it.key == "URL" }, stg, overwrite = false)
        assertThat(moved.moved).containsExactly("URL")
        assertThat(fields("$prefix/stg").get("URL").asString).isEqualTo("https://example.test")
        assertThat(fields("$prefix/dev").has("URL")).isFalse()

        val copied = service.copySecrets(connection, dev, client(connection).listSecrets(dev), stg)
        assertThat(copied.copied).containsExactly("API_TOKEN")
        assertThat(fields("$prefix/stg").keySet()).containsExactlyInAnyOrder("URL", "API_TOKEN")

        service.deleteSecrets(connection, dev, listOf("API_TOKEN")).getValue("API_TOKEN").getOrThrow()
        // the AWS secret stays, empty
        assertThat(current("$prefix/dev").string).isEqualTo("{}")
    }

    fun `test the staging-label check-and-set refuses a write made meanwhile`() {
        val connection = connection()
        val keys = keys()
        val name = "envbridge-rw/cas-${System.nanoTime()}/dev"
        api.createSecret(keys, name, """{"A":"1"}""")
        val read = current(name)

        // Someone else writes after our read: the version we would replace is no longer current
        api.putSecretValue(keys, name, """{"A":"other"}""", UUID.randomUUID().toString(), listOf(AwsApi.CURRENT))
        val ours = UUID.randomUUID().toString()
        api.putSecretValue(keys, name, """{"A":"mine"}""", ours, listOf(AwsApi.PENDING))
        val refused = api.updateVersionStage(keys, name, AwsApi.CURRENT, moveTo = ours, removeFrom = read.versionId)
        assertThat(refused.isSuccess).isFalse()
        assertThat(AwsHttp.errorCode(refused)).isEqualTo("InvalidParameterException")
        assertThat(current(name).string).isEqualTo("""{"A":"other"}""")

        // Through the provider, a fresh read writes normally and leaves no helper label behind
        val scope = SecretScope(name.substringBeforeLast('/'), "dev")
        SecretsService.getInstance().updateSecret(connection, scope, "A", SecretValue("final"))
        assertThat(fields(name).get("A").asString).isEqualTo("final")
    }

    fun `test an environment-first name layout lists, resolves and creates by the template`() {
        val connection = connection(mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{env}/{project}"))
        val client = client(connection)
        val ef = client.listProjects().first { it.id == "envbridge-it-ef" }
        assertThat(ef.environments.map { it.slug }).containsExactly("dev", "prod")
        assertThat(client.listSecrets(SecretScope("envbridge-it-ef", "prod")).single().value.reveal()).isEqualTo("ef-prod-token")

        // the same reference text resolves under both layouts: it names project and environment, not the raw name
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = "envbridge-it-ef"
            environment = "dev"
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
        val resolver = LaunchSecretResolver.getInstance(project)
        assertThat(resolver.resolve(resolver.plan(mapOf("T" to "aws-sm://envbridge-it-ef/prod#TOKEN", "S" to "aws-sm://#TOKEN"))).environment)
            .containsEntry("T", "ef-prod-token").containsEntry("S", "ef-dev-token")

        val name = "envbridge-rw-ef-${System.nanoTime()}"
        SecretsService.getInstance().createEnvironment(connection, name, "qa", "qa")
        SecretsService.getInstance().createSecret(connection, SecretScope(name, "qa"), "K", SecretValue("v"))
        assertThat(fields("qa/$name").get("K").asString).isEqualTo("v")
    }

    fun `test BatchGetSecretValue reads several secrets and reports missing ones per secret`() {
        val batch = api.batchGetSecretValue(keys(), listOf("envbridge-it/dev", "envbridge-it/prod", "envbridge-it/missing"))
        assertThat(batch.values.keys).containsExactlyInAnyOrder("envbridge-it/dev", "envbridge-it/prod")
        assertThat(batch.values.getValue("envbridge-it/prod").string).isEqualTo("""{"DB_PASSWORD":"prod-db-pass"}""")
        assertThat(batch.values.getValue("envbridge-it/dev").versionId).isNotBlank()
        assertThat(batch.errors.getValue("envbridge-it/missing").kind).isEqualTo(Kind.NOT_FOUND)

        // a launch with several secrets reads them ahead in one batch and resolves every one
        val connection = connection()
        val service = SecretsService.getInstance()
        val prefetched = service.client(connection)
        prefetched.prefetch(listOf(SecretScope("envbridge-it", "dev"), SecretScope("envbridge-it", "prod")))
        assertThat(prefetched.listSecrets(SecretScope("envbridge-it", "prod")).single().value.reveal()).isEqualTo("prod-db-pass")

        // browsing after a listing: values whose version the listing shows unchanged come from memory
        prefetched.listProjects()
        val dev = prefetched.listSecrets(SecretScope("envbridge-it", "dev"), fresh = false).associate { it.key to it.value.reveal() }
        assertThat(dev).containsEntry("DB_PASSWORD", "dev-db-pass")
    }

    fun `test descriptions, tags and rotation come from ListSecrets, and a comment edit changes the description without a new version`() {
        val connection = connection()
        val client = client(connection)
        val dev = client.listProjects().first { it.id == "envbridge-it" }.environments.first { it.slug == "dev" }
        assertThat(dev.metadata!!.description).isEqualTo("EnvBridge integration test, development")
        assertThat(dev.metadata!!.tags).containsEntry("team", "envbridge").containsEntry("tier", "dev")
        assertThat(dev.metadata!!.rotation).isNull()
        assertThat(client.listSecrets(SecretScope("envbridge-it", "dev")).map { it.comment }).containsOnly("EnvBridge integration test, development")

        val prefix = "envbridge-rw/desc-${System.nanoTime()}"
        val service = SecretsService.getInstance()
        service.createSecret(connection, SecretScope(prefix, "dev"), "A", SecretValue("1"), "First description")
        assertThat(api.describeSecret(keys(), "$prefix/dev").description).isEqualTo("First description")
        val before = current("$prefix/dev").versionId
        service.updateSecret(connection, SecretScope(prefix, "dev"), "A", SecretValue("1"), comment = "Second description")
        val described = api.describeSecret(keys(), "$prefix/dev")
        assertThat(described.description).isEqualTo("Second description")
        assertThat(described.currentVersion).isEqualTo(before)
        assertThat(current("$prefix/dev").versionId).isEqualTo(before)

        // rotation isn't configured (LocalStack would need a rotation Lambda): refused before calling AWS, and by AWS itself
        assertThatThrownBy { service.rotateSecret(connection, SecretScope("envbridge-it", "prod")) }.hasMessageContaining("Rotation isn't turned on")
        val refused = runCatching { api.rotateSecret(keys(), "envbridge-it/prod") }.exceptionOrNull() as SecretProviderException
        assertThat(refused.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(refused.message).contains("InvalidRequestException")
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

    fun `test references pinned by versionStage and versionId read older versions, and never write`() {
        val connection = connection()
        val keys = keys()
        val prefix = "envbridge-rw/ver-${System.nanoTime()}"
        val name = "$prefix/dev"
        api.createSecret(keys, name, """{"DB_PASSWORD":"v1"}""")
        val first = current(name).versionId
        api.putSecretValue(keys, name, """{"DB_PASSWORD":"v2"}""", UUID.randomUUID().toString(), listOf(AwsApi.CURRENT))
        bind(connection, prefix, "dev")

        val resolver = LaunchSecretResolver.getInstance(project)
        val result = resolver.resolve(
            resolver.plan(
                linkedMapOf(
                    "NOW" to "aws-sm://#DB_PASSWORD",
                    "BEFORE" to "aws-sm://#DB_PASSWORD?versionStage=AWSPREVIOUS",
                    "FIRST" to "aws-sm://$name#DB_PASSWORD?versionId=$first",
                    "CURRENT" to "aws-sm://$name#DB_PASSWORD?versionStage=AWSCURRENT",
                ),
            ),
        )
        assertThat(result.environment).containsEntry("NOW", "v2").containsEntry("BEFORE", "v1").containsEntry("FIRST", "v1").containsEntry("CURRENT", "v2")

        // browsing caches the versions apart
        val service = SecretsService.getInstance()
        val previous = SecretScope(prefix, "dev", version = "versionStage=AWSPREVIOUS")
        assertThat(service.secrets(connection, SecretScope(prefix, "dev")).single().value.reveal()).isEqualTo("v2")
        assertThat(service.secrets(connection, previous).single().value.reveal()).isEqualTo("v1")

        // a label no version has, and both at once
        val missing = runCatching { client(connection).listSecrets(SecretScope(prefix, "dev", version = "versionStage=NO_SUCH_LABEL")) }.exceptionOrNull() as SecretProviderException
        assertThat(missing.kind).isEqualTo(Kind.NOT_FOUND)
        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("X" to "aws-sm://#DB_PASSWORD?versionStage=AWSPREVIOUS&versionId=$first"))) }
            .hasMessageContaining("can't be combined")

        // a pinned version is never written
        assertThatThrownBy { service.updateSecret(connection, previous, "DB_PASSWORD", SecretValue("x")) }.hasMessageContaining("pinned")
        assertThatThrownBy { client(connection).updateSecret(previous, "DB_PASSWORD", SecretValue("x")) }.hasMessageContaining("only reads")
        assertThat(fields(name).get("DB_PASSWORD").asString).isEqualTo("v2")
    }

    fun `test a binary secret is read as UTF-8 text, invalid UTF-8 is refused, and neither is written`() {
        val connection = connection()
        val keys = keys()
        val prefix = "envbridge-rw/bin-${System.nanoTime()}"
        fun createBinary(name: String, bytes: ByteArray) = api.http.call(
            "CreateSecret",
            com.google.gson.JsonObject().apply {
                addProperty("Name", name)
                addProperty("SecretBinary", java.util.Base64.getEncoder().encodeToString(bytes))
                addProperty("ClientRequestToken", UUID.randomUUID().toString())
            },
            keys, "Creating $name",
        )
        createBinary("$prefix/json", """{"TOKEN":"čaj-☕","N":1}""".toByteArray(Charsets.UTF_8))
        createBinary("$prefix/raw", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x00, 0x7F))

        val client = client(connection)
        assertThat(client.listSecrets(SecretScope(prefix, "json")).associate { it.key to it.value.reveal() })
            .containsEntry("TOKEN", "čaj-☕").containsEntry("N", "1")
        val raw = runCatching { client.listSecrets(SecretScope(prefix, "raw")) }.exceptionOrNull() as SecretProviderException
        assertThat(raw.kind).isEqualTo(Kind.CONFIGURATION)
        assertThat(raw.message).contains("holds a binary value (SecretBinary), which EnvBridge doesn't read")

        // through BatchGetSecretValue too (a launch reading two secrets)
        bind(connection, prefix, "json")
        val resolver = LaunchSecretResolver.getInstance(project)
        assertThat(resolver.resolve(resolver.plan(linkedMapOf("TOKEN" to "aws-sm://#TOKEN", "OTHER" to "aws-sm://envbridge-it/dev#DB_PASSWORD"))).environment)
            .containsEntry("TOKEN", "čaj-☕").containsEntry("OTHER", "dev-db-pass")
        val batch = api.batchGetSecretValue(keys, listOf("$prefix/json", "$prefix/raw"))
        assertThat(batch.values.getValue("$prefix/json").string).isEqualTo("""{"TOKEN":"čaj-☕","N":1}""")
        assertThat(batch.values.getValue("$prefix/raw").let { it.binary && it.string == null }).isTrue()

        // writes leave the binary secret as it is
        assertThatThrownBy { SecretsService.getInstance().updateSecret(connection, SecretScope(prefix, "json"), "TOKEN", SecretValue("x")) }
            .hasMessageContaining("doesn't change it")
        assertThat(current("$prefix/json").let { it.binary && it.string == """{"TOKEN":"čaj-☕","N":1}""" }).isTrue()
    }
}
