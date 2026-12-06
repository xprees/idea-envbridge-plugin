package cz.xprees.secrets.ui.secrets

import com.intellij.icons.AllIcons
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.ui.DocumentAdapter
import com.intellij.ui.SimpleListCellRenderer
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.table.JBTable
import com.intellij.util.ui.JBUI
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.cloudflare.CloudflareApi
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.SecretsNotifications
import javax.swing.JComponent
import javax.swing.event.DocumentEvent
import javax.swing.table.AbstractTableModel

/**
 * *Sync to Cloudflare…*: pick a Cloudflare connection, account and Secrets Store or Worker, see how the [source]'s keys compare
 * with what is there **by name** (Cloudflare never returns values) and tick what to add, overwrite or delete. No value is ever
 * shown here: they are read from the source only when *Sync* runs ([CloudflareSync.run]).
 *
 * [initial] preselects a target (a paste onto a Cloudflare store or Worker); [onDone] gets the target after a sync.
 */
class SyncToCloudflareDialog(
    private val project: Project,
    private val source: CloudflareSync.SyncSource,
    private val initial: CloudflareSync.Target? = null,
    private val onDone: (CloudflareSync.Target) -> Unit = {},
) : DialogWrapper(project) {
    private val connections = SecretsAppSettings.getInstance().connections.filter { it.providerId == CloudflareProvider.ID }
    private val connectionCombo = ComboBox(connections.toTypedArray()).apply {
        renderer = SimpleListCellRenderer.create("") { it.name }
        initial?.let { target -> connections.firstOrNull { it.id == target.connection.id }?.let { selectedItem = it } }
    }
    private val accountCombo = ComboBox<ProviderProject>().apply { renderer = SimpleListCellRenderer.create("") { it.name } }
    private val targetCombo = ComboBox<ProviderEnvironment>().apply {
        renderer = SimpleListCellRenderer.create { label, value, _ ->
            label.text = value?.name.orEmpty()
            label.icon = if (value != null && isProduction(value)) AllIcons.General.Warning else null
        }
    }
    private val stripField = JBTextField(12)
    private val addField = JBTextField(12)
    private val caseCombo = ComboBox(CloudflareSync.NameCase.entries.toTypedArray()).apply {
        renderer = SimpleListCellRenderer.create("") {
            SecretsBundle.message(
                when (it) {
                    CloudflareSync.NameCase.KEEP -> "cloudflare.sync.case.keep"
                    CloudflareSync.NameCase.UPPER -> "cloudflare.sync.case.upper"
                    CloudflareSync.NameCase.LOWER -> "cloudflare.sync.case.lower"
                },
            )
        }
    }
    private val commentField = JBTextField().apply { emptyText.text = SecretsBundle.message("cloudflare.sync.comment.hint") }
    private val scopeBoxes = CloudflareApi.SCOPES.associateWith { JBCheckBox(it, it in CloudflareSync.DEFAULT_SCOPES) }
    private val status = JBLabel()

    /** The source's keys (read once), the target's names (per target), and the rows shown. */
    private var sourceKeys: List<CloudflareSync.SourceKey>? = null
    private var targetSecrets: List<CloudflareSync.TargetSecret>? = null
    private var loadedTarget: CloudflareSync.Target? = null
    private var rows: MutableList<CloudflareSync.Row> = mutableListOf()

    /** While combo boxes are filled (their selection events are ignored then). */
    private var filling = false

    /** The target being read, so a repeated selection doesn't read it twice. */
    private var loadingTarget: CloudflareSync.Target? = null

    /** Ticks the user changed, kept while the mapping changes (by action and name). */
    private val ticks = HashMap<Pair<CloudflareSync.Action, String>, Boolean>()

    private val model = object : AbstractTableModel() {
        private val columns = listOf("cloudflare.sync.column.sync", "cloudflare.sync.column.source", "cloudflare.sync.column.name", "cloudflare.sync.column.action")

        override fun getRowCount() = rows.size

        override fun getColumnCount() = columns.size

        override fun getColumnName(column: Int): String = SecretsBundle.message(columns[column])

        override fun getColumnClass(column: Int): Class<*> = if (column == 0) java.lang.Boolean::class.java else String::class.java

        override fun isCellEditable(row: Int, column: Int) = column == 0 && rows[row].enabled

        override fun getValueAt(row: Int, column: Int): Any {
            val item = rows[row]
            return when (column) {
                0 -> item.selected
                1 -> item.sourceKey.orEmpty()
                2 -> item.name
                else -> describe(item)
            }
        }

        override fun setValueAt(value: Any?, row: Int, column: Int) {
            if (column != 0 || !rows[row].enabled) return
            rows[row] = rows[row].copy(selected = value == true)
            ticks[rows[row].action to rows[row].name] = value == true
            fireTableRowsUpdated(row, row)
            updateSummary()
        }
    }

    init {
        title = SecretsBundle.message("cloudflare.sync.title", source.label)
        setOKButtonText(SecretsBundle.message("cloudflare.sync.ok"))
        connectionCombo.addActionListener { loadAccounts() }
        accountCombo.addActionListener { if (!filling) fillTargets() }
        targetCombo.addActionListener { if (!filling) loadTarget() }
        val remap = object : DocumentAdapter() {
            override fun textChanged(e: DocumentEvent) = recompute()
        }
        stripField.document.addDocumentListener(remap)
        addField.document.addDocumentListener(remap)
        caseCombo.addActionListener { recompute() }
        init()
        isOKActionEnabled = false
        if (connections.isEmpty()) status.text = SecretsBundle.message("cloudflare.sync.no.connection") else loadAccounts()
    }

    override fun createCenterPanel(): JComponent = panel {
        row(SecretsBundle.message("cloudflare.sync.connection")) { cell(connectionCombo).align(AlignX.FILL) }
        row(SecretsBundle.message("cloudflare.sync.account")) { cell(accountCombo).align(AlignX.FILL) }
        row(SecretsBundle.message("cloudflare.sync.target")) { cell(targetCombo).align(AlignX.FILL) }
        row(SecretsBundle.message("cloudflare.sync.strip")) {
            cell(stripField)
            label(SecretsBundle.message("cloudflare.sync.add"))
            cell(addField)
            label(SecretsBundle.message("cloudflare.sync.case"))
            cell(caseCombo)
        }
        row {
            val table = JBTable(model).apply {
                columnModel.getColumn(0).apply { maxWidth = JBUI.scale(50) }
                setShowGrid(false)
            }
            cell(JBScrollPane(table).apply { preferredSize = JBUI.size(680, 300) }).align(Align.FILL)
        }.resizableRow()
        row(SecretsBundle.message("cloudflare.sync.comment")) { cell(commentField).align(AlignX.FILL) }
        row(SecretsBundle.message("cloudflare.sync.scopes")) {
            scopeBoxes.values.forEach { cell(it) }
        }.rowComment(SecretsBundle.message("cloudflare.sync.scopes.comment"))
        row { cell(status) }
        row { comment(SecretsBundle.message("cloudflare.sync.note"), maxLineLength = 100) }
    }

    private fun describe(row: CloudflareSync.Row): String = when {
        row.problem != null -> SecretsBundle.message("cloudflare.sync.row.problem", row.problem)
        row.action == CloudflareSync.Action.ADD -> SecretsBundle.message(if (row.selected) "cloudflare.sync.row.add" else "cloudflare.sync.row.skip")
        row.action == CloudflareSync.Action.OVERWRITE -> SecretsBundle.message(if (row.selected) "cloudflare.sync.row.overwrite" else "cloudflare.sync.row.keep")
        else -> SecretsBundle.message(if (row.selected) "cloudflare.sync.row.delete" else "cloudflare.sync.row.only")
    }

    private fun connection(): SecretConnection? = connectionCombo.selectedItem as? SecretConnection

    private fun targetOf(environment: ProviderEnvironment?): CloudflareSync.Target? {
        val connection = connection() ?: return null
        val account = accountCombo.selectedItem as? ProviderProject ?: return null
        return environment?.let { CloudflareSync.target(connection, account.id, it) }
    }

    private fun isProduction(environment: ProviderEnvironment): Boolean {
        val target = targetOf(environment) ?: return ProdGuard.isProduction(project, environment.slug)
        return ProdGuard.isProduction(project, target.environment) || ProdGuard.isProduction(project, target.label)
    }

    private fun loadAccounts() {
        val connection = connection() ?: return
        filling = true
        try {
            accountCombo.removeAllItems()
            targetCombo.removeAllItems()
        } finally {
            filling = false
        }
        clearRows()
        status.text = SecretsBundle.message("toolwindow.loading")
        ApplicationManager.getApplication().executeOnPooledThread {
            val projects = runCatching { SecretsService.getInstance().projects(connection) }
            ApplicationManager.getApplication().invokeLater({
                if (isDisposed || connection() != connection) return@invokeLater
                projects.onSuccess { list ->
                    filling = true
                    try {
                        list.forEach(accountCombo::addItem)
                        (list.firstOrNull { it.id == initial?.accountId } ?: list.firstOrNull())?.let { accountCombo.selectedItem = it }
                    } finally {
                        filling = false
                    }
                    fillTargets()
                }.onFailure { status.text = message(it) }
            }, ModalityState.any())
        }
    }

    private fun fillTargets() {
        clearRows()
        val account = accountCombo.selectedItem as? ProviderProject
        filling = true
        try {
            targetCombo.removeAllItems()
            account?.environments?.forEach(targetCombo::addItem)
            account?.environments?.let { list -> (list.firstOrNull { it.slug == initial?.environment } ?: list.firstOrNull())?.let { targetCombo.selectedItem = it } }
        } finally {
            filling = false
        }
        account ?: return
        if (account.environments.isEmpty()) {
            status.text = SecretsBundle.message("cloudflare.sync.no.targets")
            return
        }
        loadTarget()
    }

    private fun clearRows() {
        rows = mutableListOf()
        targetSecrets = null
        loadedTarget = null
        model.fireTableDataChanged()
        isOKActionEnabled = false
    }

    /** Reads the target's names (and the source's keys, once) and compares them. */
    private fun loadTarget() {
        val target = targetOf(targetCombo.selectedItem as? ProviderEnvironment) ?: return
        if (target == loadedTarget || target == loadingTarget) return
        clearRows()
        loadingTarget = target
        scopeBoxes.values.forEach { it.isEnabled = !target.isWorker }
        commentField.isEnabled = !target.isWorker
        status.text = SecretsBundle.message("cloudflare.sync.loading", target.label)
        val known = sourceKeys
        ApplicationManager.getApplication().executeOnPooledThread {
            val loaded = runCatching { (known ?: source.keys()) to CloudflareSync.targetSecrets(target) }
            ApplicationManager.getApplication().invokeLater({
                if (loadingTarget == target) loadingTarget = null
                if (isDisposed || targetOf(targetCombo.selectedItem as? ProviderEnvironment) != target) return@invokeLater
                loaded.onSuccess { (keys, secrets) ->
                    sourceKeys = keys
                    targetSecrets = secrets
                    loadedTarget = target
                    recompute()
                }.onFailure { status.text = message(it) }
            }, ModalityState.any())
        }
    }

    private fun mapping() = CloudflareSync.NameMapping(stripField.text.trim(), addField.text.trim(), caseCombo.selectedItem as? CloudflareSync.NameCase ?: CloudflareSync.NameCase.KEEP)

    private fun recompute() {
        val keys = sourceKeys ?: return
        val secrets = targetSecrets ?: return
        rows = CloudflareSync.diff(keys, secrets, mapping(), includeOnlyInCloudflare = source.complete).map { row ->
            ticks[row.action to row.name]?.takeIf { row.enabled }?.let { row.copy(selected = it) } ?: row
        }.toMutableList()
        model.fireTableDataChanged()
        isOKActionEnabled = loadedTarget != null
        updateSummary()
        if (keys.isEmpty()) status.text = SecretsBundle.message("cloudflare.sync.nothing", source.label)
    }

    private fun updateSummary() {
        val selected = rows.filter { it.selected && it.enabled }
        status.text = SecretsBundle.message(
            "cloudflare.sync.summary",
            selected.count { it.action == CloudflareSync.Action.ADD },
            selected.count { it.action == CloudflareSync.Action.OVERWRITE },
            selected.count { it.action == CloudflareSync.Action.DELETE },
            rows.count { it.sourceKey != null } - selected.count { it.sourceKey != null },
        )
    }

    private fun options(): CloudflareSync.Options =
        CloudflareSync.Options(commentField.text.trim(), scopeBoxes.filterValues { it.isSelected }.keys.toList().takeIf { it.isNotEmpty() })

    override fun doOKAction() {
        val target = loadedTarget ?: return
        val chosen = rows.filter { it.selected && it.enabled }
        if (chosen.isEmpty()) {
            setErrorText(SecretsBundle.message("cloudflare.sync.nothing.selected"))
            return
        }
        CloudflareSync.refusal(target.connection)?.let {
            setErrorText(it)
            return
        }
        // Asked here, on the EDT; the sync itself runs under a progress
        val deletes = chosen.count { it.action == CloudflareSync.Action.DELETE }
        if (deletes > 0 && !confirmDelete(deletes, target)) return
        if (CloudflareSync.needsProductionConfirmation(project, target) && !confirmProduction(chosen.size, target)) return
        val options = options()
        val report = ProgressManager.getInstance().runProcessWithProgressSynchronously<CloudflareSync.Report, RuntimeException>(
            { CloudflareSync.run(project, target, chosen, source, options, confirmDelete = { true }, confirmProduction = { true }) },
            SecretsBundle.message("cloudflare.sync.progress", chosen.size, target.label),
            // Not cancellable: a sync half done would go unreported
            false,
            project,
        )
        super.doOKAction()
        notify(project, report)
        onDone(target)
    }

    private fun confirmDelete(count: Int, target: CloudflareSync.Target): Boolean = Messages.showYesNoDialog(
        project,
        SecretsBundle.message("cloudflare.sync.delete.message", count, target.label, source.label),
        SecretsBundle.message("cloudflare.sync.delete.title"),
        SecretsBundle.message("cloudflare.sync.delete.ok"),
        Messages.getCancelButton(),
        Messages.getWarningIcon(),
    ) == Messages.YES

    private fun confirmProduction(count: Int, target: CloudflareSync.Target): Boolean = Messages.showYesNoDialog(
        project,
        SecretsBundle.message("cloudflare.sync.prod.message", count, target.label),
        SecretsBundle.message("prod.guard.title"),
        SecretsBundle.message("cloudflare.sync.ok"),
        Messages.getCancelButton(),
        Messages.getWarningIcon(),
    ) == Messages.YES

    companion object {
        private fun message(e: Throwable): String = (e as? SecretProviderException)?.message ?: e.message ?: e.javaClass.simpleName

        /** The summary notification of a sync: counts, and the names that failed with why (never a value). */
        fun notify(project: Project?, report: CloudflareSync.Report) {
            when {
                report.refused != null -> SecretsNotifications.error(project, SecretsBundle.message("cloudflare.sync.refused.title", report.target), report.refused)
                report.failed.isEmpty() -> SecretsNotifications.info(project, SecretsBundle.message("cloudflare.sync.done", report.summary(), report.target))
                else -> SecretsNotifications.error(
                    project,
                    SecretsBundle.message("cloudflare.sync.failed.title", report.target),
                    report.summary() + "\n" + report.failureDetails(),
                )
            }
        }
    }
}
