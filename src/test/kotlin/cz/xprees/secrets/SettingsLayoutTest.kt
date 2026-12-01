package cz.xprees.secrets

import com.intellij.openapi.util.Disposer
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.ui.components.JBTextField
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.UIUtil
import cz.xprees.secrets.aws.AwsAuthMethods
import cz.xprees.secrets.aws.AwsSecretsManagerProvider
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.EnvBridgeDictionaryProvider
import java.awt.Component
import javax.swing.JCheckBox
import cz.xprees.secrets.ui.settings.ConnectionDialog
import cz.xprees.secrets.ui.settings.SecretsConfigurable
import org.assertj.core.api.Assertions.assertThat
import java.awt.Container
import java.awt.Dimension

class SettingsLayoutTest : BasePlatformTestCase() {
    /** Long texts must wrap: a page wider than a small Settings window hides the drop-down buttons on the right. */
    fun `test settings page stays narrow`() {
        val configurable = SecretsConfigurable(project)
        try {
            val component = configurable.createComponent()!!
            configurable.reset()
            val width = component.preferredSize.width
            println("SETTINGS_PREFERRED_WIDTH=$width")
            assertThat(width).isLessThanOrEqualTo(JBUI.scale(640))
        } finally {
            configurable.disposeUIResources()
        }
    }

    /** A field followed by a "Choose…" button (IAM Identity Center's Account ID) fills its row like the fields of the other rows. */
    fun `test a field with a Choose button fills its row`() {
        val sso = SecretConnection("c1", AwsSecretsManagerProvider.ID, "AWS", "https://secretsmanager.eu-west-1.amazonaws.com", AwsAuthMethods.SSO, emptyMap())
        val dialog = ConnectionDialog(project, sso)
        try {
            // The headless test peer builds no content: lay out the center panel itself
            val panel = ConnectionDialog::class.java.getDeclaredMethod("createCenterPanel").apply { isAccessible = true }.invoke(dialog) as Container
            panel.size = Dimension(JBUI.scale(700), panel.preferredSize.height)
            layOut(panel)
            val fields = UIUtil.uiTraverser(panel).filter(JBTextField::class.java).toList()
            fun field(hint: String) = fields.first { it.emptyText.text == SecretsBundle.message(hint) }
            val account = field("auth.aws.option.ssoAccountId.hint")
            val role = field("auth.aws.option.ssoRoleName.hint")
            println("ACCOUNT_ID_WIDTH=${account.width} ROLE_NAME_WIDTH=${role.width}")
            assertThat(account.width).isGreaterThan(role.width / 2)
        } finally {
            Disposer.dispose(dialog.disposable)
        }
    }

    /** The hints shown in empty fields fit them at the dialog's own width, for every secret manager and sign-in method. */
    fun `test connection dialog hints are not cut off`() {
        val cutOff = mutableListOf<String>()
        for (provider in SecretProvider.all()) for (method in provider.authMethods) {
            val baseUrl = provider.instancePresets.firstOrNull()?.second ?: "https://example.com"
            val dialog = ConnectionDialog(project, SecretConnection("c1", provider.id, provider.displayName, baseUrl, method.id, emptyMap()))
            try {
                val panel = ConnectionDialog::class.java.getDeclaredMethod("createCenterPanel").apply { isAccessible = true }.invoke(dialog) as Container
                panel.size = panel.preferredSize
                layOut(panel)
                UIUtil.uiTraverser(panel).filter(JBTextField::class.java)
                    .filter { field -> field.emptyText.text.isNotEmpty() && generateSequence<Component>(field) { it.parent }.takeWhile { it !== panel }.all { it.isVisible } }
                    .forEach { field ->
                        val room = field.width - field.insets.left - field.insets.right
                        // With a margin: the fonts of a real IDE run wider than the headless test's
                        if (field.emptyText.preferredSize.width > room * 0.9) cutOff += "${provider.id}/${method.id}: ${field.emptyText.text} (${field.emptyText.preferredSize.width} > $room)"
                    }
            } finally {
                Disposer.dispose(dialog.disposable)
            }
        }
        assertThat(cutOff).isEmpty()
    }

    /** varlock mode implies layered .env files: shown checked and disabled, while the user's own stored choice is kept. */
    fun `test varlock mode shows layered files as implied`() {
        val app = SecretsAppSettings.getInstance().state
        val savedLayered = app.layeredEnvFiles
        val savedVarlock = app.varlockCompatibility
        app.layeredEnvFiles = false
        app.varlockCompatibility = false
        val configurable = SecretsConfigurable(project)
        try {
            val component = configurable.createComponent()!!
            configurable.reset()
            val boxes = UIUtil.uiTraverser(component).filter(JCheckBox::class.java).toList()
            val varlock = boxes.single { it.text == SecretsBundle.message("settings.varlock") }
            val layered = boxes.filter { it.text == SecretsBundle.message("settings.envspec.layered") }
            fun shown() = layered.single { generateSequence<Component>(it) { c -> c.parent }.takeWhile { c -> c !== component }.all { c -> c.isVisible } }
            assertThat(shown().isSelected).isFalse()
            assertThat(shown().isEnabled).isTrue()

            varlock.doClick()
            assertThat(shown().isSelected).isTrue()
            assertThat(shown().isEnabled).isFalse()
            configurable.apply()
            assertThat(app.varlockCompatibility).isTrue()
            assertThat(app.layeredEnvFiles).isFalse()

            varlock.doClick()
            assertThat(shown().isSelected).isFalse()
            assertThat(shown().isEnabled).isTrue()
            configurable.apply()
            assertThat(configurable.isModified).isFalse()
            assertThat(app.layeredEnvFiles).isFalse()
        } finally {
            configurable.disposeUIResources()
            app.layeredEnvFiles = savedLayered
            app.varlockCompatibility = savedVarlock
        }
    }

    /** The bundled dictionary exists, so product words like varlock aren't reported as typos. */
    fun `test product words dictionary is bundled`() {
        val words = EnvBridgeDictionaryProvider::class.java.getResource(EnvBridgeDictionaryProvider.DICTIONARY)!!.readText().lines()
        assertThat(words).contains("varlock", "envspec", "openbao", "doppler", "infisical")
        val providers = com.intellij.openapi.extensions.ExtensionPointName<Any>("com.intellij.spellchecker.bundledDictionaryProvider").extensionList
        assertThat(providers.any { it is EnvBridgeDictionaryProvider }).isTrue()
    }

    private fun layOut(container: Container) {
        container.doLayout()
        container.components.filterIsInstance<Container>().forEach(::layOut)
    }
}
