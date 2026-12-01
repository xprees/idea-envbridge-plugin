package cz.xprees.secrets

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.ui.toolwindow.RunConfigurationPreviewDialog
import cz.xprees.secrets.vault.VaultProvider
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy

/** The Run Configuration Preview's texts follow the bound provider: no Infisical references or `infisical init` for Vault. */
class RunConfigurationPreviewTextTest : BasePlatformTestCase() {
    override fun tearDown() {
        try {
            SecretsAppSettings.getInstance().setConnections(emptyList())
            ProjectSecretsSettings.getInstance(project).update { connectionId = null; projectId = null; environment = null; path = null; useProjectFile = true }
        } finally {
            super.tearDown()
        }
    }

    private fun bind(providerId: String, projectId: String?) {
        val connection = SecretConnection("c-$providerId", providerId, providerId, "https://$providerId.example", SecretProvider.byId(providerId)!!.authMethods.first().id)
        SecretsAppSettings.getInstance().setConnections(listOf(connection))
        ProjectSecretsSettings.getInstance(project).update { connectionId = connection.id; this.projectId = projectId; environment = null; path = null; useProjectFile = false }
    }

    fun `test the example reference is written for the bound provider`() {
        bind(VaultProvider.ID, null)
        val vault = RunConfigurationPreviewDialog.noReferencesText(project)
        assertThat(vault).contains("DB_PASSWORD=vault://#DB_PASSWORD").doesNotContainIgnoringCase("infisical")

        bind("infisical", null)
        assertThat(RunConfigurationPreviewDialog.noReferencesText(project)).contains("DB_PASSWORD=infisical://DB_PASSWORD")

        bind("aws-secrets-manager", null)
        assertThat(RunConfigurationPreviewDialog.noReferencesText(project)).contains("DB_PASSWORD=aws-sm://#DB_PASSWORD")

        // 1Password names the vault and item in every reference: no example without a bound item
        bind("onepassword", null)
        assertThat(RunConfigurationPreviewDialog.noReferencesText(project)).doesNotContain("://").doesNotContainIgnoringCase("infisical")
        bind("onepassword", "Private")
        ProjectSecretsSettings.getInstance(project).update { path = "/Database" }
        assertThat(RunConfigurationPreviewDialog.noReferencesText(project)).contains("DB_PASSWORD=op://Private/Database/DB_PASSWORD")
    }

    fun `test the no-project error suggests only the bound provider's own project file`() {
        bind(VaultProvider.ID, null)
        val binding = SecretBindingService.getInstance(project).binding(VaultProvider())
        assertThatThrownBy { binding.defaults() }
            .hasMessageContaining("No HashiCorp Vault / OpenBao project is bound")
            .satisfies({ assertThat(it.message).doesNotContainIgnoringCase("infisical") })

        bind("infisical", null)
        val infisical = SecretBindingService.getInstance(project).binding(SecretProvider.byId("infisical")!!)
        assertThatThrownBy { infisical.defaults() }.hasMessageContaining(".infisical.yaml")
    }
}
