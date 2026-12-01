package cz.xprees.secrets

import com.intellij.codeInsight.daemon.impl.HighlightInfo
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.EditorReferences
import cz.xprees.secrets.editor.MissingSecretInspection
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat

/** The editor in `.env.<environment>` files: bare references read the environment the file name stands for. */
class EnvFileEnvironmentPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "file-env-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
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
            envFileSuffixes = null
        }
        SecretsService.getInstance().invalidate()
        assertNotNull(KeysIndex.getInstance(project).refreshNow())
    }

    override fun tearDown() {
        try {
            ProjectSecretsSettings.getInstance(project).update { envFileSuffixes = null }
            CredentialVault.removeAll(connection.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private val text = "A=infisical://PROD_ONLY\nB=infisical://API_KEY\nC=infisical://dev:API_KEY\n"

    private fun warnings(): List<String> = myFixture.doHighlighting(HighlightSeverity.WARNING).mapNotNull(HighlightInfo::getDescription)

    fun `test the missing-secret inspection checks the file's environment`() {
        myFixture.enableInspections(MissingSecretInspection::class.java)
        // prod has DB_PASSWORD and PROD_ONLY: API_KEY is missing there, the explicit dev: one is not
        myFixture.configureByText(".env.production", text)
        assertThat(warnings()).singleElement().satisfies({ assertThat(it).contains("API_KEY").contains("prod") })

        // .env.prod.local too
        myFixture.configureByText(".env.prod.local", text)
        assertThat(warnings()).singleElement().satisfies({ assertThat(it).contains("API_KEY").contains("prod") })

        // Files without an environment part and templates follow the selected environment (dev): PROD_ONLY is the one missing
        for (name in listOf(".env", ".env.local", ".env.example")) {
            myFixture.configureByText(name, text)
            assertThat(warnings()).describedAs(name).singleElement().satisfies({ assertThat(it).contains("PROD_ONLY").contains("dev") })
        }
        // A suffix no environment of the project claims: as before
        myFixture.configureByText(".env.qa", text)
        assertThat(warnings()).singleElement().satisfies({ assertThat(it).contains("PROD_ONLY") })
    }

    fun `test hover and completion use the file's environment`() {
        myFixture.configureByText(".env.production", "X=infisical://DB_PASSWORD\n")
        val infos = myFixture.doHighlighting().filter { it.toolTip?.contains("DB_PASSWORD") == true }
        assertThat(infos).isNotEmpty()
        assertThat(infos.first().toolTip).contains("<b>prod</b>").doesNotContain("prod-pass")

        myFixture.configureByText(".env.production", "X=infisical://<caret>\n")
        myFixture.completeBasic()
        assertThat(myFixture.lookupElementStrings).contains("DB_PASSWORD", "PROD_ONLY").doesNotContain("API_KEY")

        myFixture.configureByText(".env", "X=infisical://<caret>\n")
        myFixture.completeBasic()
        assertThat(myFixture.lookupElementStrings).contains("API_KEY").doesNotContain("PROD_ONLY")
    }

    fun `test the snapshot of a file and the project's table`() {
        val selected = KeysIndex.getInstance(project).current()!!
        val production = EditorReferences.snapshot(myFixture.configureByText(".env.production", ""))!!
        assertThat(production.boundEnvironment).isEqualTo("prod")
        assertThat(production.selected).isSameAs(selected)
        // New references are written without the environment: the file name gives it
        assertThat(production.reference("PROD_ONLY")).isEqualTo("infisical://PROD_ONLY")
        assertThat(production.reference("API_KEY", environment = "dev")).isEqualTo("infisical://dev:API_KEY")
        assertThat(EditorReferences.snapshot(myFixture.configureByText(".env.development", ""))).isSameAs(selected)

        ProjectSecretsSettings.getInstance(project).update { envFileSuffixes = "prod = live" }
        val reloaded = KeysIndex.getInstance(project).refreshNow()!!
        assertThat(EditorReferences.snapshot(myFixture.configureByText(".env.live", ""), reloaded)!!.boundEnvironment).isEqualTo("prod")
        assertThat(EditorReferences.snapshot(myFixture.configureByText(".env.production", ""), reloaded)).isSameAs(reloaded)
    }
}
