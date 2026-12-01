package cz.xprees.secrets.ui.toolwindow

import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.ui.JBColor
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.table.JBTable
import com.intellij.util.ui.JBUI
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.DotEnvComparison
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.isVarlockValue
import java.awt.Component
import javax.swing.JComponent
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.table.DefaultTableModel

/**
 * Compares the keys of the `.env*` files of [directory], in the style of [CompareEnvironmentsDialog]: one row per key, one
 * column per file (`.env`, `.env.local`, the others, templates last), each cell telling whether the file defines the key as a
 * reference (shown), plaintext (never shown), empty, or not at all. Unsaved editor changes count.
 */
class CompareEnvFilesDialog(project: Project, private val directory: VirtualFile) : DialogWrapper(project) {
    private val comparison: DotEnvComparison.Table = compare(directory)
    private val onlyDifferences = JBCheckBox(SecretsBundle.message("dotenv.compare.differences"))
    private val model = object : DefaultTableModel() {
        override fun isCellEditable(row: Int, column: Int) = false
    }
    private val status = JBLabel()

    init {
        title = SecretsBundle.message("dotenv.compare.title", directory.presentableUrl)
        setOKButtonText(SecretsBundle.message("preview.close"))
        model.setColumnIdentifiers(
            (listOf(SecretsBundle.message("compare.column.key")) +
                comparison.columns.map { if (it.template) SecretsBundle.message("dotenv.compare.template", it.fileName) else it.fileName }).toTypedArray(),
        )
        onlyDifferences.addActionListener { refresh() }
        init()
        refresh()
    }

    override fun createActions() = arrayOf(okAction)

    override fun createCenterPanel(): JComponent = panel {
        row {
            val table = JBTable(model).apply {
                setDefaultRenderer(Any::class.java, CellRenderer())
                autoResizeMode = JTable.AUTO_RESIZE_OFF.takeIf { comparison.columns.size > 5 } ?: JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS
            }
            cell(JBScrollPane(table).apply { preferredSize = JBUI.size(720, 360) }).align(Align.FILL)
        }.resizableRow()
        row { cell(onlyDifferences) }
        row { cell(status) }
        row { comment(SecretsBundle.message("dotenv.compare.note")) }
    }

    private fun refresh() {
        model.rowCount = 0
        val rows = if (onlyDifferences.isSelected) comparison.differing else comparison.rows
        rows.forEach { row -> model.addRow((listOf<Any>(row.key) + row.cells).toTypedArray()) }
        status.text = if (comparison.columns.isEmpty()) {
            SecretsBundle.message("dotenv.compare.none", directory.presentableUrl)
        } else {
            SecretsBundle.message("dotenv.compare.summary", comparison.rows.size, comparison.columns.size, comparison.differing.size)
        }
    }

    /** Cell text: the reference, `plaintext`, `empty` or `— missing` (dimmed). */
    private class CellRenderer : DefaultTableCellRenderer() {
        override fun getTableCellRendererComponent(table: JTable, value: Any?, isSelected: Boolean, hasFocus: Boolean, row: Int, column: Int): Component {
            val cell = value as? DotEnvComparison.Cell
            val text = when (cell?.state) {
                null -> value?.toString().orEmpty()
                DotEnvComparison.State.REFERENCE -> cell.reference.orEmpty()
                DotEnvComparison.State.PLAINTEXT -> SecretsBundle.message("dotenv.compare.plaintext")
                DotEnvComparison.State.EMPTY -> SecretsBundle.message("dotenv.compare.empty")
                DotEnvComparison.State.MISSING -> SecretsBundle.message("dotenv.compare.missing")
            }
            val component = super.getTableCellRendererComponent(table, text, isSelected, hasFocus, row, column)
            if (!isSelected) {
                foreground = when (cell?.state) {
                    DotEnvComparison.State.MISSING -> JBColor.RED
                    DotEnvComparison.State.PLAINTEXT, DotEnvComparison.State.EMPTY -> JBColor.GRAY
                    else -> table.foreground
                }
            }
            toolTipText = cell?.reference
            return component
        }
    }

    companion object {
        /** The `.env*` files directly in [directory], with what the editor holds for them (unsaved changes too). */
        fun compare(directory: VirtualFile): DotEnvComparison.Table {
            val files = ReadAction.compute<Map<String, String>, RuntimeException> {
                directory.children.orEmpty()
                    .filter { !it.isDirectory && DotEnvComparison.isEnvFile(it.name) }
                    .associate { file -> file.name to (FileDocumentManager.getInstance().getDocument(file)?.text ?: String(file.contentsToByteArray(), file.charset)) }
            }
            val schemes = SecretProvider.all().map { it.referenceScheme }
            val varlock = SecretsAppSettings.getInstance().state.varlockCompatibility
            return DotEnvComparison.compare(files, schemes) { value ->
                schemes.any { SecretReference.looksLikeReference(value, it) } || (varlock && isVarlockValue(value))
            }
        }

        /** The directory to compare for [file]: the file itself when it is a directory, else its parent. */
        fun directoryOf(file: VirtualFile): VirtualFile? = if (file.isDirectory) file else file.parent
    }
}
