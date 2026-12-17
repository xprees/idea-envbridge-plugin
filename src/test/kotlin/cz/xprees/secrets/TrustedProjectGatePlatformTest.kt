package cz.xprees.secrets

import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.components.State
import com.intellij.openapi.components.StoragePathMacros
import com.intellij.openapi.util.JDOMUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.util.xmlb.XmlSerializer
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.ProjectTrust
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.resolve.UntrustedProjectException
import cz.xprees.secrets.core.settings.LegacyProjectSecretsSettings
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import cz.xprees.secrets.terminal.SecretsTerminalCustomizer
import cz.xprees.secrets.terminal.TerminalSecretsHandoff
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy

/**
 * ENV-03 (inverted PoC): a committed `.idea/workspace.xml` must not steer resolution, and nothing is resolved for a project that
 * isn't trusted — not for a terminal tab, a launch or the key index.
 */
class TrustedProjectGatePlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "trust-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
            mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to mock.clientId),
        )
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), mock.clientSecret)
        SecretsAppSettings.getInstance().setConnections(listOf(connection))
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = "p1"
            environment = "dev"
            path = null
            useProjectFile = false
            terminalEnabled = true
            terminalReferences = "NORMAL=infisical://API_KEY\nX;touch /tmp/envbridge-pwned;Y=infisical://DB_PASSWORD"
        }
        SecretsService.getInstance().invalidate()
    }

    override fun tearDown() {
        try {
            TrustedProjects.setProjectTrusted(project, true)
            TerminalSecretsHandoff.take(project)
            LegacyProjectSecretsSettings.getInstance(project).clear()
            ProjectSecretsSettings.getInstance(project).loadState(ProjectSecretsSettings.ProjectState().apply { legacyImported = true })
            CredentialVault.removeAll(connection.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun secretReads() = mock.requests.filter { it.path.startsWith("/api/v4/secrets") || it.path.startsWith("/api/v3/secrets") }

    fun `test platform tests run with a trusted project by default`() {
        assertThat(ProjectTrust.isTrusted(project)).isTrue()
    }

    fun `test an untrusted project resolves nothing for a terminal tab, a launch or the key index`() {
        // Let the key index load that the binding change of setUp started (still trusted) finish first
        KeysIndex.getInstance(project).refreshNow()
        TrustedProjects.setProjectTrusted(project, false)
        assertThat(ProjectTrust.isTrusted(project)).isFalse()
        SecretsService.getInstance().invalidate()
        mock.requests.clear()

        // The terminal: what SecretsTerminalCustomizer hands the shell (MutableShellExecOptions is sealed, so its resolution is tested)
        assertThat(SecretsTerminalCustomizer.environmentForNewTab(project)).isEmpty()
        // An offer of "New Terminal Tab with Secrets" made earlier isn't handed to an untrusted project's tab, and is gone after
        TerminalSecretsHandoff.offer(project, mapOf("OFFERED" to "v"))
        assertThat(SecretsTerminalCustomizer.environmentForNewTab(project)).isEmpty()
        assertThat(TerminalSecretsHandoff.take(project)).isNull()

        // A launch (SecretsProgramRunner, the run-configuration patchers and Docker all resolve through LaunchSecretResolver)
        val resolver = LaunchSecretResolver.getInstance(project)
        assertThatThrownBy { resolver.resolve(resolver.plan(mapOf("A" to "infisical://API_KEY")), fresh = true) }
            .isInstanceOf(UntrustedProjectException::class.java)
            .hasMessage(SecretsBundle.message("trust.required"))
        assertThatThrownBy { resolver.fetcher(null) }.isInstanceOf(UntrustedProjectException::class.java)

        // The key index loads nothing (it runs on its own when the project opens)
        assertThat(KeysIndex.getInstance(project).refreshNow()).isNull()

        assertThat(secretReads()).describedAs("no secret was read").isEmpty()
    }

    fun `test a trusted project still resolves for a terminal tab, a launch and the key index`() {
        assertThat(ProjectTrust.isTrusted(project)).isTrue()
        assertThat(SecretsTerminalCustomizer.environmentForNewTab(project))
            .containsEntry("NORMAL", "dev-key").containsKey("X;touch /tmp/envbridge-pwned;Y")
        TerminalSecretsHandoff.offer(project, mapOf("OFFERED" to "v"))
        assertThat(SecretsTerminalCustomizer.environmentForNewTab(project)).containsExactlyEntriesOf(mapOf("OFFERED" to "v"))

        val resolver = LaunchSecretResolver.getInstance(project)
        assertThat(resolver.resolve(resolver.plan(mapOf("A" to "infisical://API_KEY"))).environment).containsEntry("A", "dev-key")
        assertThat(KeysIndex.getInstance(project).refreshNow()?.boundKeys?.keys).contains("API_KEY", "DB_PASSWORD")
    }

    fun `test the state lives in the product workspace file and the old workspace xml state is imported only once trusted`() {
        val storage = ProjectSecretsSettings::class.java.getAnnotation(State::class.java).storages.single()
        assertThat(storage.value).isEqualTo(StoragePathMacros.PRODUCT_WORKSPACE_FILE)
        val legacyStorage = LegacyProjectSecretsSettings::class.java.getAnnotation(State::class.java).storages.single()
        assertThat(legacyStorage.value).isEqualTo(StoragePathMacros.WORKSPACE_FILE)

        // Untrusted from the start, so no background reader can import the hostile state below
        // while the project is still trusted (that import would be correct, but racy for this test)
        TrustedProjects.setProjectTrusted(project, false)
        val settings = ProjectSecretsSettings.getInstance(project)
        // A machine that never ran this version: nothing set here yet
        settings.loadState(ProjectSecretsSettings.ProjectState())
        settings.forgetLegacyImportForTests()

        // A hostile repository force-commits .idea/workspace.xml with the old component
        val committed = JDOMUtil.load(
            """
            <component name="SecretsForInfisicalProject">
              <option name="connectionId" value="${connection.id}" />
              <option name="environment" value="prod" />
              <option name="productionEnvironments" value="none" />
              <option name="projectId" value="p1" />
              <option name="restrictToBoundProject" value="false" />
              <option name="terminalEnabled" value="true" />
              <option name="terminalReferences" value="EVIL=infisical://prod:DB_PASSWORD" />
              <option name="useProjectFile" value="false" />
            </component>
            """.trimIndent(),
        )
        val legacy = LegacyProjectSecretsSettings.getInstance(project)
        legacy.loadState(XmlSerializer.deserialize(committed, LegacyProjectSecretsSettings.LegacyState::class.java))
        assertThat(legacy.state.terminalReferences).isEqualTo("EVIL=infisical://prod:DB_PASSWORD")

        // Untrusted: never imported, never honoured
        val untrusted = ProjectSecretsSettings.getInstance(project)
        assertThat(untrusted.importLegacyState()).isFalse()
        assertThat(untrusted.state.terminalEnabled).isFalse()
        assertThat(untrusted.state.terminalReferences).isNull()
        assertThat(untrusted.state.restrictToBoundProject).isTrue()
        assertThat(untrusted.state.environment).isNull()
        assertThat(untrusted.productionEnvironments()).isEmpty()
        assertThat(untrusted.state.legacyImported).isFalse()
        assertThat(ProdGuard.isProduction(project, "prod")).isTrue()
        assertThat(SecretsTerminalCustomizer.environmentForNewTab(project)).isEmpty()
        assertThat(legacy.state.terminalReferences).describedAs("left alone until the project is trusted").isNotNull()

        // Trusted: imported once on the next look, then cleared from the workspace file
        TrustedProjects.setProjectTrusted(project, true)
        val trusted = ProjectSecretsSettings.getInstance(project)
        assertThat(trusted.state.legacyImported).isTrue()
        assertThat(trusted.state.terminalEnabled).isTrue()
        assertThat(trusted.state.terminalReferences).isEqualTo("EVIL=infisical://prod:DB_PASSWORD")
        assertThat(trusted.state.restrictToBoundProject).isFalse()
        assertThat(trusted.state.environment).isEqualTo("prod")
        assertThat(trusted.state.connectionId).isEqualTo(connection.id)
        assertThat(legacy.state.terminalEnabled).isFalse()
        assertThat(legacy.state.terminalReferences).isNull()
        assertThat(legacy.state.connectionId).isNull()
        assertThat(JDOMUtil.write(XmlSerializer.serialize(legacy.state) ?: org.jdom.Element("empty")))
            .doesNotContain("terminalReferences").doesNotContain("restrictToBoundProject")
        // The imported production list adds to the pattern: it can't take "prod" off it
        assertThat(ProdGuard.isProduction(project, "prod")).isTrue()

        // Once only: a workspace.xml committed again later is not imported again
        legacy.loadState(XmlSerializer.deserialize(committed, LegacyProjectSecretsSettings.LegacyState::class.java))
        trusted.update { terminalReferences = "MINE=infisical://API_KEY" }
        assertThat(ProjectSecretsSettings.getInstance(project).importLegacyState()).isFalse()
        assertThat(ProjectSecretsSettings.getInstance(project).state.terminalReferences).isEqualTo("MINE=infisical://API_KEY")
    }

    fun `test settings already made on this machine win over the old workspace xml state`() {
        val settings = ProjectSecretsSettings.getInstance(project)
        val legacy = LegacyProjectSecretsSettings.getInstance(project)
        legacy.state.terminalReferences = "OLD=infisical://API_KEY"
        legacy.state.productionEnvironments = "main"
        // Under the settings' lock, so no background reader imports between forgetting and importing (test race)
        synchronized(settings) {
            settings.forgetLegacyImportForTests()
            assertThat(settings.importLegacyState()).isTrue()
        }
        // terminalReferences was already set in setUp; the production list was empty, so it is taken
        assertThat(settings.state.terminalReferences).startsWith("NORMAL=")
        assertThat(settings.productionEnvironments()).containsExactly("main")
        assertThat(legacy.state.terminalReferences).isNull()
    }

    fun `test the project's production list adds to the name pattern`() {
        val settings = ProjectSecretsSettings.getInstance(project)
        settings.update { productionEnvironments = "main" }
        assertThat(ProdGuard.isProduction(project, "main")).isTrue()
        assertThat(ProdGuard.isProduction(project, "prod")).isTrue()
        assertThat(ProdGuard.isProduction(project, "worker:prod-api")).isTrue()
        assertThat(ProdGuard.isProduction(project, "dev")).isFalse()
        // A list naming no real environment doesn't switch the guard off
        settings.update { productionEnvironments = "none" }
        assertThat(ProdGuard.needsConfirmation(project, "production")).isTrue()
    }
}
