package cz.xprees.secrets.ui.secrets

import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.ui.DocumentAdapter
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import com.intellij.util.ui.UIUtil
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.run.SecretsNotifications
import cz.xprees.secrets.ui.EnvironmentSwitch
import javax.swing.JComponent
import javax.swing.event.DocumentEvent

/**
 * Changes an environment's name and slug (*Edit Environment…*), where the provider can ([SecretProvider.canRenameEnvironments]).
 * A new slug breaks whatever names the old one (references, other machines' bindings, run configurations, CI), which the
 * dialog says while the slug differs; this project's IDE binding follows ([EnvironmentSwitch.environmentRenamed]). A production
 * environment asks once more.
 */
class EditEnvironmentDialog(
    private val project: Project,
    private val connection: SecretConnection,
    private val projectId: String,
    private val projectName: String,
    private val environment: ProviderEnvironment,
    private val existingSlugs: Collection<String>,
    private val onSaved: (ProviderEnvironment) -> Unit = {},
) : DialogWrapper(project) {
    private val provider = SecretProvider.byId(connection.providerId)
    private val hasNames = provider?.environmentsHaveNames != false
    private val nameField = JBTextField(environment.name, 30)
    private val slugField = JBTextField(environment.slug, 30)
    private val slugWarning = JBLabel(SecretsBundle.message("edit.environment.slug.warning", com.intellij.openapi.util.text.StringUtil.escapeXmlEntities(example()))).apply {
        icon = com.intellij.icons.AllIcons.General.Warning
        foreground = UIUtil.getContextHelpForeground()
        setCopyable(false)
        setAllowAutoWrapping(true)
        isVisible = false
    }

    init {
        title = SecretsBundle.message("edit.environment.title", environment.name)
        setOKButtonText(SecretsBundle.message("edit.environment.save"))
        slugField.document.addDocumentListener(object : DocumentAdapter() {
            override fun textChanged(e: DocumentEvent) {
                slugWarning.isVisible = slugField.text.trim() != environment.slug
            }
        })
        init()
    }

    /** A reference naming this environment, as the provider writes it (`infisical://dev:KEY`), for the warning. */
    private fun example(): String {
        val provider = provider ?: return environment.slug
        return runCatching {
            // Defaults naming another environment make the grammar write this one out
            provider.referenceGrammar.build(provider.referenceScheme, SecretScope(projectId, environment.slug, "/"), "KEY", SecretReference.Defaults(projectId, "\u0000"))
                .format()
        }.getOrDefault(environment.slug)
    }

    override fun createCenterPanel(): JComponent = panel {
        if (hasNames) row(SecretsBundle.message("new.environment.name")) { cell(nameField).align(AlignX.FILL).focused() }
        row(SecretsBundle.message("new.environment.slug")) { cell(slugField).align(AlignX.FILL) }
        row { cell(slugWarning).align(AlignX.FILL) }
        row { comment(SecretsBundle.message("edit.environment.note", projectName)) }
    }

    override fun getPreferredFocusedComponent(): JComponent = if (hasNames) nameField else slugField

    override fun doValidate(): ValidationInfo? {
        val slug = slugField.text.trim()
        return when {
            hasNames && nameField.text.isBlank() -> ValidationInfo(SecretsBundle.message("new.environment.invalid.name"), nameField)
            !SLUG.matches(slug) -> ValidationInfo(SecretsBundle.message("edit.environment.invalid.slug"), slugField)
            slug != environment.slug && slug in existingSlugs -> ValidationInfo(SecretsBundle.message("new.environment.exists", slug), slugField)
            else -> null
        }
    }

    override fun doOKAction() {
        val name = if (hasNames) nameField.text.trim() else environment.name
        val slug = slugField.text.trim()
        if (name == environment.name && slug == environment.slug) return super.doOKAction()
        val guarded = listOf(environment.slug, slug).distinct().filter { ProdGuard.needsConfirmation(project, it) }
        if (guarded.isNotEmpty() && Messages.showOkCancelDialog(
                project, SecretsBundle.message("edit.environment.prod.message", environment.slug), SecretsBundle.message("prod.guard.title"),
                SecretsBundle.message("edit.environment.save"), Messages.getCancelButton(), Messages.getWarningIcon(),
            ) != Messages.OK
        ) return
        val saved = try {
            ProgressManager.getInstance().runProcessWithProgressSynchronously<ProviderEnvironment, SecretProviderException>(
                { SecretsService.getInstance().renameEnvironment(connection, projectId, environment, name, slug) },
                SecretsBundle.message("edit.environment.saving", environment.slug),
                true,
                project,
            )
        } catch (e: SecretProviderException) {
            setErrorText(e.message ?: e.kind.name)
            return
        }
        val rebound = EnvironmentSwitch.environmentRenamed(project, connection, projectId, environment.slug, saved.slug)
        val details = if (rebound) SecretsBundle.message("edit.environment.rebound", saved.slug) else ""
        SecretsNotifications.info(project, SecretsBundle.message("edit.environment.saved", saved.name, saved.slug, projectName), details)
        super.doOKAction()
        onSaved(saved)
    }

    companion object {
        /** Lowercase letters and digits, separated by single dashes or underscores (Doppler configs: `dev_feature`). */
        private val SLUG = Regex("""[a-z0-9]+(?:[-_][a-z0-9]+)*""")
    }
}
