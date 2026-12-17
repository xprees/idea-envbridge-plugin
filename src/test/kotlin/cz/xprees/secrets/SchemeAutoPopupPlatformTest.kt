package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.testFramework.fixtures.CompletionAutoPopupTester
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat

/** The scheme popup of a `.env` binding comment, typed as a person types it (auto-popup on). */
class SchemeAutoPopupPlatformTest : BasePlatformTestCase() {
    private lateinit var tester: CompletionAutoPopupTester

    override fun runInDispatchThread(): Boolean = false

    override fun setUp() {
        super.setUp()
        tester = CompletionAutoPopupTester(myFixture)
        SecretsAppSettings.getInstance().setConnections(
            listOf(SecretConnection("popup-test", InfisicalProvider.ID, "Test", "http://127.0.0.1:9", InfisicalAuthMethods.MACHINE_IDENTITY, emptyMap())),
        )
    }

    override fun tearDown() {
        try {
            SecretsAppSettings.getInstance().setConnections(emptyList())
        } finally {
            super.tearDown()
        }
    }

    fun `test typing the hash of a binding comment opens the schemes`() {
        tester.runWithAutoPopupEnabled {
            myFixture.configureByText(".env", "API_URL=http://localhost:8080 <caret>\n")
            tester.typeWithPauses("#")
            assertThat(myFixture.lookupElementStrings).contains("infisical://", "doppler://")
        }
    }

    fun `test typing a space after the hash opens the schemes`() {
        tester.runWithAutoPopupEnabled {
            myFixture.configureByText(".env", "API_URL=http://localhost:8080 #<caret>\n")
            tester.typeWithPauses(" ")
            assertThat(myFixture.lookupElementStrings).contains("infisical://")
        }
    }

    fun `test a plain value doesn't open anything`() {
        tester.runWithAutoPopupEnabled {
            myFixture.configureByText(".env", "PORT=<caret>\n")
            tester.typeWithPauses("80")
            assertThat(myFixture.lookup).isNull()
        }
    }
}
