package cz.xprees.secrets.database

import com.intellij.database.access.DatabaseCredentials
import com.intellij.database.dataSource.DatabaseAuthProvider
import com.intellij.database.dataSource.DatabaseConnectionConfig
import com.intellij.database.dataSource.DatabaseConnectionInterceptor.ProtoConnection
import com.intellij.database.dataSource.DatabaseConnectionPoint
import com.intellij.database.dataSource.url.template.MutableParametersHolder
import com.intellij.database.dataSource.url.template.ParametersHolder
import com.intellij.ui.DocumentAdapter
import com.intellij.openapi.ui.TextFieldWithBrowseButton
import com.intellij.ui.components.JBTextField
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.editor.SecretKeyPicker
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import javax.swing.JComponent
import javax.swing.event.DocumentEvent
import com.intellij.openapi.project.Project
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Database data sources (DataGrip and the Database tools of the other IDEs): an authentication option "Infisical" whose user
 * and password are secret references (`infisical://DB_USER`) or plain values. They are resolved when a connection opens,
 * passed to the driver and never stored; only the references are saved with the data source.
 */
class InfisicalDatabaseAuthProvider : DatabaseAuthProvider {
    override fun getId(): String = ID

    override fun getDisplayName(): String = SecretsBundle.message("database.auth.name")

    override fun getApplicability(
        point: DatabaseConnectionPoint,
        level: DatabaseAuthProvider.ApplicabilityLevel,
    ): DatabaseAuthProvider.ApplicabilityLevel.Result = DatabaseAuthProvider.ApplicabilityLevel.Result.APPLICABLE

    override suspend fun interceptConnection(proto: ProtoConnection, silent: Boolean): Boolean {
        val point = proto.connectionPoint
        val references = linkedMapOf(
            "user" to point.getAdditionalProperty(PROP_USER).orEmpty(),
            "password" to point.getAdditionalProperty(PROP_PASSWORD).orEmpty(),
        ).filterValues { it.isNotBlank() }
        if (references.isEmpty()) return true
        // Network and credential store access: off the calling thread
        val resolved = withContext(Dispatchers.IO) {
            val resolver = LaunchSecretResolver.getInstance(proto.project)
            resolver.resolve(resolver.plan(references)).environment
        }
        resolved["user"]?.let { proto.connectionProperties["user"] = it }
        resolved["password"]?.let { proto.connectionProperties["password"] = it }
        return true
    }

    /**
     * The user and password fields, holding references (stored as data source properties, never as credentials).
     *
     * Deliberately still this deprecated method: it is the only widget API every supported IDE has. Its replacements differ per
     * generation and none spans them all: 2026.1 (261) offers `configureWidget(AuthWidgetBuilder, …)`, which 2026.2 (262)
     * removed again in favour of `getAuthParams(DatabaseConnectionConfig)`, absent from 261. In each of them the data source
     * dialog (`DatabaseAuthPanel.initWidget`) calls this method first and uses its widget when non-null, falling back to the
     * generation's own replacement only otherwise, so overriding it keeps the same fields everywhere. Revisit when sinceBuild
     * reaches 262: then implement `getAuthParams` and drop this override.
     */
    @Suppress("OVERRIDE_DEPRECATION")
    override fun createWidget(project: Project?, credentials: DatabaseCredentials, config: DatabaseConnectionConfig): DatabaseAuthProvider.AuthWidget =
        InfisicalAuthWidget(project)

    companion object {
        const val ID = "cz.xprees.secrets.infisical"
        const val PROP_USER = "cz.xprees.secrets.user"
        const val PROP_PASSWORD = "cz.xprees.secrets.password"
    }
}

/**
 * The "EnvBridge secrets" authentication fields of a data source: references, not values. The "…" button of each field picks a
 * secret of the bound environment (as *Bind to Secret…* does in `.env` files) and writes its reference.
 */
internal class InfisicalAuthWidget(private val project: Project?) : DatabaseAuthProvider.AuthWidget {
    internal val user = referenceField("DB_USER", "USER")
    internal val password = referenceField("DB_PASSWORD", "PASSWORD")
    private val component = panel {
        row(SecretsBundle.message("database.auth.user")) { cell(user).align(AlignX.FILL).resizableColumn() }
        row(SecretsBundle.message("database.auth.password")) { cell(password).align(AlignX.FILL).resizableColumn() }
        row { comment(SecretsBundle.message("database.auth.comment")) }
    }

    /** A text field for a reference, with a "…" button that picks one; [example] is the key shown as empty text. */
    private fun referenceField(example: String, wanted: String): TextFieldWithBrowseButton {
        val field = JBTextField().apply { emptyText.text = exampleReference(example) }
        return TextFieldWithBrowseButton(field).apply {
            button.toolTipText = SecretsBundle.message("database.auth.pick")
            setButtonEnabled(project != null)
            addActionListener {
                val project = project ?: return@addActionListener
                // The key already written in the field ranks first, else names like USER / PASSWORD
                val current = field.text.trim().substringAfterLast('#').substringAfterLast('/').substringAfterLast(':').ifBlank { wanted }
                SecretKeyPicker.choose(project, current, show = { it.showUnderneathOf(this) }) { reference -> field.text = reference }
            }
        }
    }

    /** [key] as the bound provider writes a reference to it (`vault://#DB_USER`, `aws-sm://#DB_USER`, …), Infisical's form without a binding. */
    private fun exampleReference(key: String): String =
        project?.let { runCatching { SecretBindingService.getInstance(it).boundReference(key, readProjectFile = false) }.getOrNull() }
            ?: "infisical://$key"

    override fun onChanged(runnable: Runnable) {
        val listener = object : DocumentAdapter() {
            override fun textChanged(e: DocumentEvent) = runnable.run()
        }
        user.textField.document.addDocumentListener(listener)
        password.textField.document.addDocumentListener(listener)
    }

    override fun save(config: DatabaseConnectionConfig, copyCredentials: Boolean) {
        config.setAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_USER, user.text.trim())
        config.setAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_PASSWORD, password.text.trim())
    }

    override fun reset(point: DatabaseConnectionPoint, resetCredentials: Boolean) {
        user.text = point.getAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_USER).orEmpty()
        password.text = point.getAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_PASSWORD).orEmpty()
    }

    override fun isPasswordChanged(): Boolean = false

    override fun hidePassword() = Unit

    override fun reloadCredentials() = Unit

    override fun getComponent(): JComponent = component

    override fun getPreferredFocusedComponent(): JComponent = user.textField

    override fun forceSave() = Unit

    override fun updateFromUrl(holder: ParametersHolder) = Unit

    override fun updateUrl(holder: MutableParametersHolder) = Unit
}
