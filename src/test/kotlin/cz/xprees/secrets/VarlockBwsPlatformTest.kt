package cz.xprees.secrets

import com.intellij.execution.RunManager
import com.intellij.execution.configuration.EnvironmentVariablesData
import com.intellij.execution.configurations.ConfigurationTypeUtil
import com.intellij.lang.javascript.buildTools.npm.rc.NpmRunConfiguration
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bws.BwsAuthMethods
import cz.xprees.secrets.bws.BwsMemory
import cz.xprees.secrets.bws.BwsProvider
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.EnvFileReferences
import cz.xprees.secrets.run.LaunchChecks
import cz.xprees.secrets.run.VarlockLaunch
import cz.xprees.secrets.run.VarlockLaunchException
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.nio.file.Files
import java.nio.file.Path

/**
 * The varlock mode with `bitwarden(secretId)` of `@varlock/bitwarden-plugin` 2.0.3 against [MockBws]: the secret is found by
 * its ID in any project the machine account may read, through EnvBridge's Secrets Manager connection (the header's access
 * token is never used), and `apiUrl=` / `identityUrl=` pick the connection.
 */
class VarlockBwsPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBws
    private val connections = mutableListOf<SecretConnection>()
    private val app get() = SecretsAppSettings.getInstance().state

    override fun setUp() {
        super.setUp()
        mock = MockBws()
        connection("Secrets")
        app.varlockCompatibility = true
    }

    override fun tearDown() {
        try {
            app.varlockCompatibility = false
            connections.forEach { CredentialVault.removeAll(it.id, listOf(BwsAuthMethods.OPTION_ACCESS_TOKEN)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            BwsMemory.forget(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(name: String): SecretConnection {
        val connection = SecretConnection("varlock-bws-${System.nanoTime()}", BwsProvider.ID, name, mock.baseUrl, BwsAuthMethods.ACCESS_TOKEN)
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(BwsAuthMethods.OPTION_ACCESS_TOKEN), MockBws.SDK_TOKEN)
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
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
    private fun launch(schema: String): Pair<LaunchChecks.Outcome, EnvResolution.Result> {
        val dir = Files.createTempDirectory("varlock-bws")
        Files.writeString(dir.resolve(".env.schema"), schema.trimIndent() + "\n")
        val resolver = LaunchSecretResolver.getInstance(project)
        val prepared = EnvFileReferences.prepare(npm(dir), emptyMap(), resolver, null)
        VarlockLaunch.checkProblems(prepared.varlock)
        val resolved = resolver.resolve(resolver.plan(prepared.envs), environment = null)
        val result = VarlockLaunch.resolve(project, prepared, resolved, resolver, SecretBindingService.environmentOverride(emptyMap()))
        return LaunchChecks.apply(prepared, result, emptyMap()) to result
    }

    private fun failure(schema: String): String {
        var message = ""
        assertThatThrownBy { launch(schema) }.isInstanceOf(VarlockLaunchException::class.java).satisfies({ message = it.message.orEmpty() })
        return message
    }

    fun `test bitwarden reads secrets by ID in any project, through the connection`() {
        val (outcome, result) = launch(
            """
            # @initBitwarden(accessToken=${'$'}BWS_ACCESS_TOKEN)
            # @initBitwarden(id=secrets, accessToken=${'$'}BWS_ACCESS_TOKEN, cacheTtl="1h")
            # @defaultSensitive=false
            # ---
            # @type=bitwardenAccessToken
            BWS_ACCESS_TOKEN=0.00000000-0000-4000-8000-000000000000.from-the-file:AAAAAAAAAAAAAAAAAAAAAA==
            DB_PASSWORD=bitwarden("${MockBws.BACKEND_DB_PASSWORD}")
            UPPER=bitwarden("${MockBws.BACKEND_DB_PASSWORD.uppercase()}")
            LOOSE=bitwarden(secrets, "${MockBws.SDK_SECRET}")
            URL="postgres://app:${'$'}{DB_PASSWORD}@db"
            """,
        )
        assertThat(outcome.environment)
            .containsEntry("DB_PASSWORD", "backend-pass")
            .containsEntry("UPPER", "backend-pass")
            .containsEntry("LOOSE", "TEST")
            .containsEntry("URL", "postgres://app:backend-pass@db")
            .doesNotContainKey("BWS_ACCESS_TOKEN")
        assertThat(outcome.maskedValues).contains("backend-pass")
        // EnvBridge signs in with the connection's access token, never the file's
        assertThat(mock.requests.filter { it.path.endsWith("/connect/token") }.map { it.body }).allMatch { !it.contains("from-the-file") }
        val source = result.sources["DB_PASSWORD"] as EnvResolution.Source.Varlock
        assertThat(source.functions).containsExactly("bitwarden")
        assertThat(source.secrets.map { it.reference.format() }).containsExactly("bws://${MockBws.BACKEND}/DB_PASSWORD")
    }

    fun `test apiUrl and identityUrl pick the connection with those addresses`() {
        val (outcome, _) = launch(
            """
            # @initBitwarden(accessToken=${'$'}T, apiUrl="${mock.baseUrl}/api", identityUrl="${mock.baseUrl}/identity")
            # ---
            T=
            X=bitwarden("${MockBws.BACKEND_DB_PASSWORD}")
            """,
        )
        assertThat(outcome.environment).containsEntry("X", "backend-pass")
        assertThat(failure("# @initBitwarden(accessToken=\$T, apiUrl=\"https://api.bitwarden.com\")\n# ---\nT=\nX=bitwarden(\"${MockBws.BACKEND_DB_PASSWORD}\")"))
            .contains("@initBitwarden uses https://api.bitwarden.com, but no EnvBridge connection does")
        assertThat(mock.requests).noneMatch { it.path.endsWith("/connect/token") && it.body.contains("bitwarden.com") }
    }

    fun `test bitwarden stops the launch for an unknown secret or an ID that isn't one`() {
        assertThat(failure("# @initBitwarden(accessToken=\$T)\n# ---\nT=\nX=bitwarden(\"00000000-0000-4000-8000-00000000abcd\")"))
            .contains("X: bitwarden() reads a secret that doesn't exist in the projects the machine account can read (no secret has the ID 00000000-0000-4000-8000-00000000abcd)")
        assertThat(failure("# @initBitwarden(accessToken=\$T)\n# ---\nT=\nX=bitwarden(\"DB_PASSWORD\")")).contains("X: bitwarden() expects a secret ID (a UUID")
        assertThat(failure("# @initBitwarden(accessToken=\$T)\n# ---\nT=\nX=bitwarden()")).contains("expects a secret ID")
    }
}
