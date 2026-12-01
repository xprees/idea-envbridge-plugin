package cz.xprees.secrets

import com.intellij.execution.RunManager
import com.intellij.execution.configuration.EnvironmentVariablesData
import com.intellij.execution.configurations.ConfigurationTypeUtil
import com.intellij.lang.javascript.buildTools.npm.rc.NpmRunConfiguration
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.aws.AwsAuthMethods
import cz.xprees.secrets.aws.AwsSecretsManagerProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.doppler.DopplerAuthMethods
import cz.xprees.secrets.doppler.DopplerProvider
import cz.xprees.secrets.run.EnvFileReferences
import cz.xprees.secrets.run.LaunchChecks
import cz.xprees.secrets.run.VarlockLaunch
import cz.xprees.secrets.run.VarlockLaunchException
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.nio.file.Files
import java.nio.file.Path

/**
 * The varlock mode with the Doppler and AWS plugins' functions (`doppler()`, `awsSecret()`), as `@varlock/doppler-plugin` 2.0.2 and
 * `@varlock/aws-secrets-plugin` 1.3.0 define them, against `MockDoppler` and `MockAwsSecretsManager`; `awsParam()`, the bulk
 * loaders and the plugins' data types.
 */
class VarlockProvidersPlatformTest : BasePlatformTestCase() {
    private lateinit var doppler: MockDoppler
    private lateinit var aws: MockAwsSecretsManager
    private val connections = mutableListOf<SecretConnection>()
    private val app get() = SecretsAppSettings.getInstance().state
    private val dollar = "$"

    override fun setUp() {
        super.setUp()
        doppler = MockDoppler()
        aws = MockAwsSecretsManager()
        val dopplerConnection = SecretConnection("varlock-doppler-${System.nanoTime()}", DopplerProvider.ID, "Doppler", doppler.baseUrl, DopplerAuthMethods.TOKEN)
        CredentialVault.set(dopplerConnection.id, CredentialVault.secretOptionSlot(DopplerAuthMethods.OPTION_TOKEN), "dp.pt.personal")
        connections += dopplerConnection
        connections += awsConnection("AWS")
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = dopplerConnection.id
            projectId = "backend"
            environment = "dev"
            path = null
            useProjectFile = false
            restrictToBoundProject = false
        }
        SecretsService.getInstance().invalidate()
        app.varlockCompatibility = true
    }

    private fun awsConnection(name: String, options: Map<String, String> = emptyMap()): SecretConnection {
        val connection = SecretConnection(
            "varlock-aws-${System.nanoTime()}", AwsSecretsManagerProvider.ID, name, aws.baseUrl, AwsAuthMethods.ACCESS_KEY,
            mapOf(AwsAuthMethods.OPTION_REGION to aws.region) + options,
        )
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_ACCESS_KEY_ID), "AKIAMOCKKEY000000001")
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(AwsAuthMethods.OPTION_SECRET_ACCESS_KEY), "mock-secret-key/1")
        return connection
    }

    override fun tearDown() {
        try {
            app.varlockCompatibility = false
            CredentialVault.removeAll(connections[0].id, listOf(DopplerAuthMethods.OPTION_TOKEN))
            connections.drop(1).forEach { CredentialVault.removeAll(it.id, AwsAuthMethods.SECRET_KEYS) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null; useProjectFile = true; restrictToBoundProject = true }
            SecretsService.getInstance().invalidate()
            doppler.close()
            aws.close()
        } finally {
            super.tearDown()
        }
    }

    private fun npm(packageDir: Path): NpmRunConfiguration {
        val type = ConfigurationTypeUtil.findConfigurationType("js.build_tools.npm")!!
        val template = type.configurationFactories.first().createTemplateConfiguration(project)
        val configuration = RunManager.getInstance(project).createConfiguration(template, template.factory!!).configuration as NpmRunConfiguration
        Files.writeString(packageDir.resolve("package.json"), "{}")
        configuration.runSettings = configuration.runSettings.toBuilder()
            .setEnvData(EnvironmentVariablesData.create(emptyMap(), true, null))
            .setPackageJsonPath(packageDir.resolve("package.json").toString())
            .build()
        return configuration
    }

    /** What the runner does in its background task, without starting anything. */
    private fun launch(schema: String): LaunchChecks.Outcome {
        val dir = Files.createTempDirectory("varlock-providers")
        Files.writeString(dir.resolve(".env.schema"), schema.trimIndent() + "\n")
        val configuration = npm(dir)
        val resolver = LaunchSecretResolver.getInstance(project)
        val prepared = EnvFileReferences.prepare(configuration, emptyMap(), resolver, null)
        VarlockLaunch.checkProblems(prepared.varlock)
        val resolved = resolver.resolve(resolver.plan(prepared.envs), environment = null)
        val result = VarlockLaunch.resolve(project, prepared, resolved, resolver, SecretBindingService.environmentOverride(emptyMap()))
        return LaunchChecks.apply(prepared, result, emptyMap())
    }

    private fun failure(schema: String): String {
        var message = ""
        assertThatThrownBy { launch(schema) }.isInstanceOf(VarlockLaunchException::class.java).satisfies({ message = it.message.orEmpty() })
        return message
    }

    fun `test doppler reads the instance's project and config, the item's key by default, and named instances`() {
        val environment = launch(
            """
            # @initDoppler(project=backend, config=prd, serviceToken=${dollar}DOPPLER_TOKEN)
            # @initDoppler(id=dev, project=backend, config=dev, serviceToken=${dollar}DEV_TOKEN)
            # @defaultSensitive=false
            # ---
            # @type=dopplerServiceToken
            DOPPLER_TOKEN=dp.st.from-the-file
            DEV_TOKEN=
            DB_PASSWORD=doppler()
            API=doppler("API_KEY")
            DEV=doppler(dev, "DB_PASSWORD")
            """,
        )
        assertThat(environment.environment).containsEntry("DB_PASSWORD", "prd-pass").containsEntry("API", "prd-api").containsEntry("DEV", "dev-pass")
        // dopplerServiceToken is sensitive and internal (the plugin's registerDataType): masked, and not handed to the process
        assertThat(environment.environment).doesNotContainKey("DOPPLER_TOKEN")
        assertThat(environment.maskedValues).contains("dp.st.from-the-file", "prd-pass")
        // The service token in the file was never sent: EnvBridge signs in with its connection
        assertThat(doppler.requests.map { it.authorization }).allMatch { it == null || !it.contains("from-the-file") }

        // No allowMissing in the Doppler plugin: a missing secret always fails, and the message doesn't suggest it
        val message = failure("# @initDoppler(project=backend, config=prd, serviceToken=${dollar}T)\n# ---\nT=\nGONE=doppler(\"NOPE\", allowMissing=true)")
        assertThat(message).contains("GONE: doppler() reads a secret that doesn't exist").doesNotContain("allowMissing")
    }

    fun `test awsSecret reads names, JSON keys, nested keys, whole secrets and prefixes`() {
        aws.put("myapp/dev", """{"DB_PASSWORD":"pw","port":5432,"db":{"host":"db.internal"},"a.b":"dotted"}""")
        aws.put("plain/token", "tok-123")
        aws.put("ONLY_NAME", "named-like-the-item")
        val environment = launch(
            """
            # @initAws(region=eu-west-1)
            # @initAws(id=pref, region=eu-west-1, namePrefix="myapp/")
            # ---
            PW=awsSecret("myapp/dev#DB_PASSWORD")
            PORT=awsSecret("myapp/dev", key=port)
            HOST=awsSecret("myapp/dev#db.host")
            DOTTED=awsSecret("myapp/dev#a.b")
            TOKEN=awsSecret("plain/token")
            WHOLE=awsSecret("myapp/dev")
            ONLY_NAME=awsSecret()
            PREFIXED=awsSecret(pref, "dev#DB_PASSWORD")
            """,
        ).environment
        assertThat(environment)
            .containsEntry("PW", "pw")
            .containsEntry("PORT", "5432")
            .containsEntry("HOST", "db.internal")
            .containsEntry("DOTTED", "dotted")
            .containsEntry("TOKEN", "tok-123")
            .containsEntry("ONLY_NAME", "named-like-the-item")
            .containsEntry("PREFIXED", "pw")
        // The whole secret is its stored JSON, types kept, as varlock passes SecretString through
        val whole = com.google.gson.JsonParser.parseString(environment["WHOLE"]).asJsonObject
        assertThat(whole.keySet()).containsExactlyInAnyOrder("DB_PASSWORD", "port", "db", "a.b")
        assertThat(whole.get("port").asJsonPrimitive.isNumber).isTrue()
        assertThat(whole.get("db").isJsonObject).isTrue()
        assertThat(whole.get("db").asJsonObject.get("host").asString).isEqualTo("db.internal")

        // JSON null stays null in a whole secret (as varlock keeps it); a binary secret is read as its UTF-8 text, as varlock does
        aws.put("nullable", """{"none":null,"s":"x"}""")
        aws.put("bin", null, """{"k":"v-☕"}""".toByteArray(Charsets.UTF_8))
        val more = launch("# @initAws(region=eu-west-1)\n# ---\nNULLABLE=awsSecret(\"nullable\")\nBIN=awsSecret(\"bin#k\")\nBIN_WHOLE=awsSecret(\"bin\")").environment
        assertThat(more["NULLABLE"]).isEqualTo("""{"none":null,"s":"x"}""")
        assertThat(more).containsEntry("BIN", "v-☕").containsEntry("BIN_WHOLE", """{"k":"v-☕"}""")

        // A string holding JSON text isn't walked into, as in varlock (only nested objects are)
        aws.put("stringly", """{"db":"{\"host\":\"x\"}"}""")
        assertThat(failure("# @initAws(region=eu-west-1)\n# ---\nX=awsSecret(\"stringly#db.host\")")).contains("X: awsSecret() reads a secret that doesn't exist")
        assertThat(failure("# @initAws(region=eu-west-1)\n# ---\nX=awsSecret(\"myapp/dev#db.nope\")")).contains("X: awsSecret() reads a secret that doesn't exist").doesNotContain("allowMissing")
        // A region no connection has
        assertThat(failure("# @initAws(region=us-east-1)\n# ---\nX=awsSecret(\"myapp/dev#DB_PASSWORD\")")).contains("us-east-1")
    }

    fun `test awsSecret names the secret literally under a connection's name layout`() {
        val layout = awsConnection("Layout", mapOf(AwsAuthMethods.OPTION_NAME_LAYOUT to "{env}/{project}"))
        connections += layout
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        aws.put("dev/myapp", """{"DB_PASSWORD":"layout-pw"}""")
        aws.put("myapp/dev", """{"DB_PASSWORD":"other-pw"}""")
        // id=Layout maps to the connection named Layout; the name is the secret's literal name, whatever the layout
        val environment = launch("# @initAws(id=Layout, region=eu-west-1)\n# ---\nPW=awsSecret(Layout, \"dev/myapp#DB_PASSWORD\")").environment
        assertThat(environment).containsEntry("PW", "layout-pw")
        assertThat(failure("# @initAws(id=Layout, region=eu-west-1)\n# ---\nPW=awsSecret(Layout, \"single#DB_PASSWORD\")"))
            .contains("PW: awsSecret()").contains("doesn't follow the name layout {env}/{project}")
    }

    fun `test awsParam, vaultToken and bulk loaders stop the launch with a specific message`() {
        assertThat(failure("# @initAws(region=eu-west-1)\n# ---\nURL=awsParam(\"/prod/app/url\")"))
            .contains("URL: awsParam() reads AWS Systems Manager Parameter Store, which EnvBridge doesn't support").contains("awsSecret(")
        assertThat(failure("# @initHcpVault(url=\"http://127.0.0.1:1\")\n# ---\nT=vaultToken()")).contains("T: vaultToken() is refused")
        assertThat(failure("# @initDoppler(project=backend, config=dev, serviceToken=${dollar}T)\n# @setValuesBulk(dopplerBulk())\n# ---\nT=\nA="))
            .contains("@setValuesBulk(dopplerBulk()) is not supported").contains("doppler://*")
        assertThat(failure("# @setValuesBulk(infisicalBulk(path=\"/db\"))\n# ---\nA="))
            .contains("@setValuesBulk(infisicalBulk()) is not supported").contains("infisical://*")
        assertThat(failure("# @setValuesBulk(opLoadEnvironment(abc123))\n# ---\nA="))
            .contains("doesn't read 1Password Environments").contains("op(op://vault/item/field)")
        assertThat(failure("# ---\nA=dopplerBulk()")).contains("A: dopplerBulk() loads many secrets at once and only works in @setValuesBulk")
        // enabled=false: varlock loads nothing, so nothing is refused either
        assertThat(launch("# @setValuesBulk(dopplerBulk(), enabled=false)\n# @defaultRequired=false\n# ---\nA=plain").environment).containsEntry("A", "plain")
    }
}
