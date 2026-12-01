package cz.xprees.secrets

import com.intellij.openapi.util.Disposer
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.ui.components.JBTextField
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.UIUtil
import cz.xprees.secrets.aws.AwsAuthMethods
import cz.xprees.secrets.aws.AwsSecretsManagerProvider
import cz.xprees.secrets.core.model.SecretConnection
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

    private fun layOut(container: Container) {
        container.doLayout()
        container.components.filterIsInstance<Container>().forEach(::layOut)
    }
}
