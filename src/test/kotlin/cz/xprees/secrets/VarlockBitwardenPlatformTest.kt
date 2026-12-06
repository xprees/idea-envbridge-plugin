package cz.xprees.secrets

import com.intellij.execution.RunManager
import com.intellij.execution.configuration.EnvironmentVariablesData
import com.intellij.execution.configurations.ConfigurationTypeUtil
import com.intellij.lang.javascript.buildTools.npm.rc.NpmRunConfiguration
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.bitwarden.BitwardenAuthMethods
import cz.xprees.secrets.bitwarden.BitwardenKdfUpgrade
import cz.xprees.secrets.bitwarden.BitwardenNative
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SignInInteraction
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
 * The varlock mode with `bwp()` of `@varlock/bitwarden-plugin` 2.0.3 against [MockBitwarden]: the item is what `bw get item`
 * finds anywhere in the vault, fields are read as the plugin reads them (`field=totp` is the stored seed), and EnvBridge's
 * Bitwarden connection signs in instead of `bw` (the header's session token is never used).
 */
class VarlockBitwardenPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockBitwarden
    private val connections = mutableListOf<SecretConnection>()
    private val app get() = SecretsAppSettings.getInstance().state
    private val defaultNotifier = BitwardenKdfUpgrade.notifier
    private lateinit var databaseId: String
    private val seed = "otpauth://totp/Acme:dev?secret=JBSWY3DPEHPK3PXP&issuer=Acme"

    override fun setUp() {
        super.setUp()
        BitwardenKdfUpgrade.notifier = { _, _, _ -> }
        mock = MockBitwarden()
        val work = mock.addFolder("Work")
        databaseId = mock.addItem(
            "Database", folderId = work, username = "admin", password = "db-pass", totp = seed, uris = listOf("https://db.acme.test/login"),
            notes = "primary", fields = listOf(MockBitwarden.Field("API_KEY", "k-123"), MockBitwarden.Field("Region", "eu", type = 0)),
        )
        mock.addItem("Shared DB", collectionIds = listOf(mock.addCollection("Engineering")), password = "org-pass", itemKey = true)
        mock.addItem("Runbook", type = 2, notes = "restart it")
        mock.addItem("API", password = "api-pass")
        mock.addItem("API Gateway", password = "gw-pass")
        val connection = connection("Bitwarden")
        SecretsService.getInstance().client(connection).signIn(Interaction())
        SecretsService.getInstance().invalidate()
        app.varlockCompatibility = true
    }

    override fun tearDown() {
        try {
            app.varlockCompatibility = false
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsService.getInstance().invalidate()
            BitwardenNative.forgetMemory(null)
            BitwardenKdfUpgrade.notifier = defaultNotifier
            BitwardenKdfUpgrade.forget(null)
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun connection(name: String): SecretConnection {
        val connection = SecretConnection(
            "varlock-bw-${System.nanoTime()}", BitwardenProvider.ID, name, mock.baseUrl, BitwardenAuthMethods.PASSWORD,
            mapOf(BitwardenAuthMethods.OPTION_EMAIL to mock.email),
        )
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private inner class Interaction : SignInInteraction {
        override fun openBrowser(url: String) {}
        override fun isCancelled() = false
        override fun askPassword(title: String, prompt: String): CharArray = mock.password.toCharArray()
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
        val dir = Files.createTempDirectory("varlock-bitwarden")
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

    fun `test bwp reads items anywhere in the vault, the password by default and the stored TOTP seed`() {
        val (outcome, result) = launch(
            """
            # @initBwp(sessionToken=${'$'}BW_SESSION)
            # @initBwp(id=work, masterPassword=${'$'}BW_PASSWORD)
            # @defaultSensitive=false
            # ---
            # @type=bwSessionToken
            BW_SESSION=from-the-file
            BW_PASSWORD=
            PW=bwp("Database")
            USER=bwp("Database", field=username)
            KEY=bwp("Database", field=api_key)
            REGION=bwp("Database", field="Region")
            SEED=bwp("Database", field=totp)
            URI=bwp("Database", field=uri)
            NOTES=bwp("Database", field=notes)
            DEFAULT=bwp("Database", field="")
            BY_ID=bwp("$databaseId")
            BY_HOST=bwp("db.acme.test admin")
            ORG=bwp("Shared DB")
            NOTE=bwp(work, "Runbook", field=notes)
            URL="https://${'$'}{USER}:${'$'}{PW}@db"
            """,
        )
        val environment = outcome.environment
        assertThat(environment)
            .containsEntry("PW", "db-pass")
            .containsEntry("USER", "admin")
            .containsEntry("KEY", "k-123")
            .containsEntry("REGION", "eu")
            // varlock hands out the stored seed (here an otpauth:// URI), not a code
            .containsEntry("SEED", seed)
            .containsEntry("URI", "https://db.acme.test/login")
            .containsEntry("NOTES", "primary")
            .containsEntry("DEFAULT", "db-pass")
            .containsEntry("BY_ID", "db-pass")
            .containsEntry("BY_HOST", "db-pass")
            .containsEntry("ORG", "org-pass")
            .containsEntry("NOTE", "restart it")
            .containsEntry("URL", "https://admin:db-pass@db")
        // bwSessionToken is sensitive and internal: masked and not handed to the process, and EnvBridge never used it
        assertThat(environment).doesNotContainKey("BW_SESSION")
        assertThat(outcome.maskedValues).contains("db-pass", seed, "from-the-file")
        assertThat(mock.requests.map { it.authorization }).allMatch { it == null || !it.contains("from-the-file") }
        // The sources name the function and the reference it is labelled with
        val source = result.sources["PW"] as EnvResolution.Source.Varlock
        assertThat(source.functions).containsExactly("bwp")
        assertThat(source.secrets.map { it.reference.format() }).containsExactly("bw://Database/password")
    }

    fun `test bwp stops the launch when the search finds no item, several items or no such field`() {
        assertThat(failure("# @initBwp()\n# ---\nX=bwp(\"Nothing like it\")"))
            .contains("X: bwp() reads a secret that doesn't exist in the Bitwarden vault (no item matches \"Nothing like it\"").doesNotContain("allowMissing")
        assertThat(failure("# @initBwp()\n# ---\nX=bwp(\"api\")"))
            .contains("X: bwp() \"api\" finds several items").contains("\"API\" (login, ID").contains("\"API Gateway\"").doesNotContain("api-pass")
        assertThat(failure("# @initBwp()\n# ---\nX=bwp(\"Runbook\")")).contains("X: bwp() Item \"Runbook\" has no password field")
        assertThat(failure("# @initBwp()\n# ---\nX=bwp(\"Database\", field=nope)"))
            .contains("has no field \"nope\"").contains("custom fields: API_KEY, Region").doesNotContain("k-123")
        assertThat(failure("# @initBwp()\n# ---\nX=bwp(\"Work/Database\")")).contains("X: bwp() an item query with / can't be read")
    }
}
