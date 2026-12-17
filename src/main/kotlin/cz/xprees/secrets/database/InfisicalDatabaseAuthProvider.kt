package cz.xprees.secrets.database

import com.intellij.database.access.DatabaseCredentials
import com.intellij.database.dataSource.DatabaseAuthProvider
import com.intellij.database.dataSource.DatabaseConnectionConfig
import com.intellij.database.dataSource.DatabaseConnectionInterceptor.ProtoConnection
import com.intellij.database.dataSource.DatabaseConnectionPoint
import com.intellij.database.dataSource.url.template.MutableParametersHolder
import com.intellij.database.dataSource.url.template.ParametersHolder
import com.intellij.icons.AllIcons
import com.intellij.ui.DocumentAdapter
import com.intellij.openapi.ui.TextFieldWithBrowseButton
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.AlignY
import com.intellij.ui.dsl.builder.RowsRange
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.run.SecretsNotifications
import java.util.concurrent.ConcurrentHashMap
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
 * Database data sources (DataGrip and the Database tools of the other IDEs): an authentication option "EnvBridge secrets" whose
 * password is a secret reference (`infisical://DB_PASSWORD`) and whose user is a reference or a plain name. References are
 * resolved when a connection opens and the values passed to the driver, never stored.
 *
 * Both fields are saved as data source *additional properties*, which the IDE writes to the shared, VCS-tracked
 * `.idea/dataSources.xml` (not `dataSources.local.xml`). So the widget never saves a password that is not a reference
 * ([PasswordValue]). A plain password stored by an earlier version still connects, with a warning, until it is replaced.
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
        // A plain password an earlier version saved: still used (nobody is locked out), but the user is told to replace it
        if (PasswordValue.of(references["password"].orEmpty()) is PasswordValue.Plain) warnLegacyPassword(proto.project, point)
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

    /** Once per data source and IDE session: a notification that its password is a plain value in `dataSources.xml`. */
    private fun warnLegacyPassword(project: Project, point: DatabaseConnectionPoint) {
        val dataSource = runCatching { point.dataSource }.getOrNull()
        val name = dataSource?.name ?: "?"
        if (!warnedLegacy.add(dataSource?.uniqueId ?: name)) return
        SecretsNotifications.warning(
            project,
            SecretsBundle.message("database.legacy.password.title"),
            SecretsBundle.message("database.legacy.password.content", name),
        )
    }

    companion object {
        const val ID = "cz.xprees.secrets.infisical"
        const val PROP_USER = "cz.xprees.secrets.user"
        const val PROP_PASSWORD = "cz.xprees.secrets.password"

        private val warnedLegacy: MutableSet<String> = ConcurrentHashMap.newKeySet()
    }
}

/**
 * What the password field holds, read with the reference grammars of every provider ([SecretReference.parse], as launches read
 * values). Only [Blank] and [Reference] may be saved: anything else would land in the shared `.idea/dataSources.xml`.
 */
internal sealed interface PasswordValue {
    data object Blank : PasswordValue

    data class Reference(val text: String) : PasswordValue

    /** A known scheme (`infisical://...`) that doesn't parse: refused, as a launch would refuse it. */
    data class Malformed(val reason: String) : PasswordValue

    /** Not a reference of any provider: a password itself. */
    data object Plain : PasswordValue

    companion object {
        fun of(text: String): PasswordValue {
            val value = text.trim()
            if (value.isEmpty()) return Blank
            val schemes = runCatching { SecretProvider.all().map { it.referenceScheme } }.getOrDefault(emptyList())
            return try {
                if (SecretReference.parse(value, schemes) != null) Reference(value) else Plain
            } catch (e: IllegalArgumentException) {
                Malformed(e.message ?: "Malformed reference")
            }
        }
    }
}

/**
 * The "EnvBridge secrets" authentication fields of a data source: references, not values. The "…" button of each field picks a
 * secret of the bound environment (as *Bind to Secret…* does in `.env` files) and writes its reference.
 *
 * The password field stays a readable text field rather than a `JBPasswordField`: what it may hold is a reference, which is not
 * secret, has to be checked by eye (key, environment, path) and is written by the picker. A plain password is refused there
 * and then (error outline and an inline warning; `AuthWidget` has no validation hook) and never saved. A plain password stored
 * by an earlier version is not put into the field, so it is never shown; it stays in place, so the data source still connects,
 * until a reference replaces it or *Remove* clears it.
 */
internal class InfisicalAuthWidget(private val project: Project?) : DatabaseAuthProvider.AuthWidget {
    internal val user = referenceField("DB_USER", "USER")
    internal val password = referenceField("DB_PASSWORD", "PASSWORD")

    /** The stored password is a plain value from an earlier version: kept for connecting, never shown, never written again. */
    internal var legacyPlainPassword = false
        private set

    /** The user chose to remove that legacy plain password: [save] clears it. */
    private var removeLegacy = false
    private val changeListeners = mutableListOf<Runnable>()
    private lateinit var refusedRows: RowsRange
    private lateinit var legacyRows: RowsRange

    private val component = panel {
        row(SecretsBundle.message("database.auth.user")) { cell(user).align(AlignX.FILL).resizableColumn() }
        row(SecretsBundle.message("database.auth.password")) { cell(password).align(AlignX.FILL).resizableColumn() }
        refusedRows = rowsRange {
            row {
                icon(AllIcons.General.Error).align(AlignY.TOP)
                text(SecretsBundle.message("database.auth.password.refused"))
            }
        }
        legacyRows = rowsRange {
            row {
                icon(AllIcons.General.Warning).align(AlignY.TOP)
                text(SecretsBundle.message("database.auth.password.legacy"))
            }
            row {
                link(SecretsBundle.message("database.auth.password.legacy.remove")) { removeLegacyPassword() }
            }
        }
        row { comment(SecretsBundle.message("database.auth.comment")) }
    }

    init {
        password.textField.document.addDocumentListener(object : DocumentAdapter() {
            override fun textChanged(e: DocumentEvent) = updateValidation()
        })
        updateValidation()
    }

    /** Whether the password field holds something [save] refuses to write (a plain password or a malformed reference). */
    internal val passwordRefused: Boolean
        get() = PasswordValue.of(password.text).let { it is PasswordValue.Plain || it is PasswordValue.Malformed }

    /** Whether the warning about a legacy plain password shows. */
    internal val legacyWarningShown: Boolean
        get() = legacyPlainPassword && !removeLegacy && PasswordValue.of(password.text) !is PasswordValue.Reference

    /** The *Remove* link of the legacy warning: the next [save] clears the stored plain password. */
    internal fun removeLegacyPassword() {
        removeLegacy = true
        updateValidation()
        changeListeners.forEach(Runnable::run)
    }

    private fun updateValidation() {
        val value = PasswordValue.of(password.text)
        val refused = value is PasswordValue.Plain || value is PasswordValue.Malformed
        refusedRows.visible(refused)
        legacyRows.visible(legacyWarningShown)
        val field = password.textField
        field.putClientProperty("JComponent.outline", if (refused) "error" else null)
        field.toolTipText = (value as? PasswordValue.Malformed)?.reason
        field.repaint()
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
        changeListeners += runnable
        val listener = object : DocumentAdapter() {
            override fun textChanged(e: DocumentEvent) = runnable.run()
        }
        user.textField.document.addDocumentListener(listener)
        password.textField.document.addDocumentListener(listener)
    }

    /**
     * Writes the user and a password reference. A password that isn't a reference is never written: the stored property is left as
     * it was (a reference saved before, a legacy plain value that still has to connect, or nothing). A blank field clears the
     * password, except that it keeps a legacy plain value the user hasn't chosen to remove (the field never shows that value).
     */
    override fun save(config: DatabaseConnectionConfig, copyCredentials: Boolean) {
        config.setAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_USER, user.text.trim())
        when (val value = PasswordValue.of(password.text)) {
            is PasswordValue.Reference -> config.setAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_PASSWORD, value.text)
            PasswordValue.Blank -> if (!legacyPlainPassword || removeLegacy) {
                config.setAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_PASSWORD, "")
            }
            PasswordValue.Plain, is PasswordValue.Malformed -> Unit // refused: shown in the widget, nothing written
        }
    }

    override fun reset(point: DatabaseConnectionPoint, resetCredentials: Boolean) {
        user.text = point.getAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_USER).orEmpty()
        val stored = point.getAdditionalProperty(InfisicalDatabaseAuthProvider.PROP_PASSWORD).orEmpty()
        legacyPlainPassword = PasswordValue.of(stored) is PasswordValue.Plain
        removeLegacy = false
        // A legacy plain password is never put on screen; the warning says it is there
        password.text = if (legacyPlainPassword) "" else stored
        updateValidation()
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
