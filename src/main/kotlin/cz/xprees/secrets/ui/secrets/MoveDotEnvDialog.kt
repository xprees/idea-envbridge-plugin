package cz.xprees.secrets.ui.secrets

import com.intellij.icons.AllIcons
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.editor.Document
import com.intellij.openapi.editor.event.DocumentEvent
import com.intellij.openapi.editor.event.DocumentListener
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.ui.SimpleListCellRenderer
import com.intellij.ui.TextFieldWithAutoCompletion
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.table.JBTable
import com.intellij.util.Alarm
import com.intellij.util.ui.JBUI
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.editor.DotEnvMove
import cz.xprees.secrets.run.SecretsNotifications
import javax.swing.JComponent
import javax.swing.table.AbstractTableModel

/**
 * The preview of *Move File to Secret Manager…*: the target environment and folder (the environment the file name names, else
 * the bound one), and each plaintext key with what happens to it (create / overwrite / skip). Values are masked unless *Show
 * values* is ticked. *Move* writes the ticked keys and puts references in the file for those that were written.
 */
class MoveDotEnvDialog(
    private val project: Project,
    private val fileName: String,
    private val document: Document,
    private val connection: SecretConnection,
    private val projectId: String,
    environments: List<String>,
    environment: String,
    path: String,
    private val candidates: List<DotEnvMove.Candidate>,
) : DialogWrapper(project) {
    private val environmentCombo = ComboBox((environments.ifEmpty { listOf(environment) }).toTypedArray()).apply {
        selectedItem = environment
        renderer = SimpleListCellRenderer.create { label, value, _ ->
            label.text = value
            label.icon = if (value != null && ProdGuard.isProduction(project, value)) AllIcons.General.Warning else null
        }
    }
    private val pathField = TextFieldWithAutoCompletion.create(project, listOf(path), true, path)
    private val reveal = JBCheckBox(SecretsBundle.message("dotenv.move.reveal"))
    private val status = JBLabel()
    private val reload = Alarm(Alarm.ThreadToUse.SWING_THREAD, disposable)

    /** The plan for the target being shown; null while it is read (or reading failed). */
    private var items: MutableList<DotEnvMove.Item>? = null
    private var loadedScope: SecretScope? = null

    private val model = object : AbstractTableModel() {
        private val columns = listOf("dotenv.move.column.move", "dotenv.move.column.key", "dotenv.move.column.value", "dotenv.move.column.action")

        override fun getRowCount() = items?.size ?: 0

        override fun getColumnCount() = columns.size

        override fun getColumnName(column: Int): String = SecretsBundle.message(columns[column])

        override fun getColumnClass(column: Int): Class<*> = if (column == 0) java.lang.Boolean::class.java else String::class.java

        override fun isCellEditable(row: Int, column: Int) = column == 0

        override fun getValueAt(row: Int, column: Int): Any {
            val item = items!![row]
            return when (column) {
                0 -> item.selected
                1 -> item.key
                2 -> if (reveal.isSelected) item.value else "•".repeat(8)
                else -> SecretsBundle.message(
                    when {
                        !item.selected -> "dotenv.move.skip"
                        item.action == DotEnvMove.Action.CREATE -> "dotenv.move.create"
                        item.action == DotEnvMove.Action.OVERWRITE -> "dotenv.move.overwrite"
                        else -> "dotenv.move.same"
                    },
                )
            }
        }

        override fun setValueAt(value: Any?, row: Int, column: Int) {
            val list = items ?: return
            if (column != 0) return
            list[row] = list[row].copy(selected = value == true)
            fireTableRowsUpdated(row, row)
            updateSummary()
        }
    }

    init {
        title = SecretsBundle.message("dotenv.move.title", fileName)
        setOKButtonText(SecretsBundle.message("dotenv.move.ok"))
        environmentCombo.addActionListener { load() }
        environmentCombo.addActionListener { loadFolders() }
        pathField.addDocumentListener(object : DocumentListener {
            override fun documentChanged(event: DocumentEvent) {
                reload.cancelAllRequests()
                reload.addRequest({ load() }, 400)
            }
        })
        reveal.addActionListener { model.fireTableDataChanged() }
        init()
        loadFolders()
        load()
    }

    override fun createCenterPanel(): JComponent = panel {
        row(SecretsBundle.message("new.secret.environment")) { cell(environmentCombo) }
        row(SecretsBundle.message("new.secret.folder")) { cell(pathField).align(AlignX.FILL).comment(SecretsBundle.message("new.secret.folder.comment")) }
        row {
            val table = JBTable(model).apply {
                columnModel.getColumn(0).apply { maxWidth = JBUI.scale(60) }
                setShowGrid(false)
            }
            cell(JBScrollPane(table).apply { preferredSize = JBUI.size(620, 320) }).align(Align.FILL)
        }.resizableRow()
        row { cell(reveal) }
        row { cell(status) }
        row { comment(SecretsBundle.message("dotenv.move.note")) }
    }

    private fun scope(): SecretScope? {
        val environment = environmentCombo.selectedItem as? String ?: return null
        val path = pathField.text.trim()
        if (path.isNotEmpty() && !path.startsWith("/")) return null
        return SecretScope(projectId, environment, SecretScope.normalizePath(path))
    }

    /** Reads what the target folder already has and recomputes the plan (a stale answer for another target is dropped). */
    private fun load() {
        val scope = scope() ?: return
        items = null
        loadedScope = null
        model.fireTableDataChanged()
        isOKActionEnabled = false
        status.text = SecretsBundle.message("dotenv.move.loading", scope.environment, scope.path)
        ApplicationManager.getApplication().executeOnPooledThread {
            val existing = runCatching { DotEnvMove.existing(connection, scope) }
            ApplicationManager.getApplication().invokeLater({
                if (isDisposed || scope() != scope) return@invokeLater
                existing.onSuccess {
                    items = DotEnvMove.plan(candidates, it).toMutableList()
                    loadedScope = scope
                    isOKActionEnabled = true
                    model.fireTableDataChanged()
                    updateSummary()
                }.onFailure { e -> status.text = (e as? SecretProviderException)?.message ?: e.message ?: e.javaClass.simpleName }
            }, ModalityState.any())
        }
    }

    private fun loadFolders() {
        val environment = environmentCombo.selectedItem as? String ?: return
        ApplicationManager.getApplication().executeOnPooledThread {
            val folders = runCatching { SecretsService.getInstance().allFolders(connection, projectId, environment) }.getOrNull() ?: return@executeOnPooledThread
            ApplicationManager.getApplication().invokeLater({
                if (!isDisposed && environmentCombo.selectedItem == environment) pathField.setVariants(folders)
            }, ModalityState.any())
        }
    }

    private fun updateSummary() {
        val list = items ?: return
        val selected = list.filter { it.selected }
        status.text = SecretsBundle.message(
            "dotenv.move.summary",
            selected.count { it.action == DotEnvMove.Action.CREATE },
            selected.count { it.action == DotEnvMove.Action.OVERWRITE },
            selected.count { it.action == DotEnvMove.Action.SAME },
            list.size - selected.size,
        )
    }

    override fun doValidate(): ValidationInfo? = when {
        !pathField.text.trim().let { it.isEmpty() || it.startsWith("/") } -> ValidationInfo(SecretsBundle.message("new.secret.invalid.folder"), pathField)
        else -> null
    }

    override fun doOKAction() {
        val scope = loadedScope ?: return
        val chosen = items.orEmpty().filter { it.selected }
        if (chosen.isEmpty()) {
            setErrorText(SecretsBundle.message("dotenv.move.nothing.selected"))
            return
        }
        DotEnvMove.refusal(connection)?.let {
            setErrorText(it)
            return
        }
        DotEnvMove.fileRefusal(project, document)?.let {
            setErrorText(it)
            return
        }
        if (ProdGuard.needsConfirmation(project, scope.environment) && !confirmProduction(chosen.size, scope.environment)) return
        val where = "${scope.environment}:${scope.path}"
        val outcomes = ProgressManager.getInstance().runProcessWithProgressSynchronously<Map<String, Result<cz.xprees.secrets.core.provider.WriteOutcome?>>, RuntimeException>(
            { DotEnvMove.write(connection, scope, chosen) },
            SecretsBundle.message("dotenv.move.progress", chosen.size, where),
            // Not cancellable: a move half done would go unreported
            false,
            project,
        )
        val report = DotEnvMove.applyReferences(project, document, connection, scope, outcomes)
        super.doOKAction()
        notify(report, where)
    }

    private fun confirmProduction(count: Int, environment: String): Boolean = Messages.showYesNoDialog(
        project,
        SecretsBundle.message("dotenv.move.prod.message", count, environment),
        SecretsBundle.message("prod.guard.title"),
        SecretsBundle.message("dotenv.move.ok"),
        Messages.getCancelButton(),
        Messages.getWarningIcon(),
    ) == Messages.YES

    private fun notify(report: DotEnvMove.Report, where: String) {
        val details = listOfNotNull(
            report.pending.takeIf { it.isNotEmpty() }?.let { SecretsBundle.message("dotenv.move.pending", it.joinToString()) },
            report.failed.takeIf { it.isNotEmpty() }?.let { failed ->
                SecretsBundle.message("dotenv.move.failed", failed.entries.joinToString("; ") { (key, reason) -> "$key ($reason)" })
            },
        ).joinToString("\n")
        if (report.failed.isEmpty()) {
            SecretsNotifications.info(project, SecretsBundle.message("dotenv.move.done", report.moved.size, where), details)
        } else {
            SecretsNotifications.error(
                project,
                SecretsBundle.message("dotenv.move.failed.title", where),
                listOf(SecretsBundle.message("dotenv.move.done", report.moved.size, where), details).joinToString("\n"),
            )
        }
    }
}
