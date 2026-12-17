package cz.xprees.secrets.ui.secrets

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.util.ThrowableComputable
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.psi.PsiManager
import com.intellij.ui.SimpleListCellRenderer
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBRadioButton
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.table.JBTable
import com.intellij.util.ui.JBUI
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.cloudflare.wrangler.DevVarsFill
import cz.xprees.secrets.cloudflare.wrangler.LocalDevSource
import cz.xprees.secrets.cloudflare.wrangler.LocalSecretsStoreSeed
import cz.xprees.secrets.cloudflare.wrangler.WranglerLocalDev
import cz.xprees.secrets.cloudflare.wrangler.WranglerModel
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.resolve.EnvNames
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.run.SecretsNotifications
import java.nio.file.Path
import javax.swing.ButtonGroup
import javax.swing.JComponent
import javax.swing.table.AbstractTableModel

/** A table of rows with a tick box in the first column; only enabled rows can be ticked. */
private class TickTableModel<T>(
    private val columns: List<String>,
    private val cells: (T) -> List<String>,
    private val enabled: (T) -> Boolean,
    private val selected: (T) -> Boolean,
    private val withSelected: (T, Boolean) -> T,
    private val onChange: () -> Unit,
) : AbstractTableModel() {
    var rows: List<T> = emptyList()
        set(value) {
            field = value
            fireTableDataChanged()
        }

    override fun getRowCount() = rows.size

    override fun getColumnCount() = columns.size + 1

    override fun getColumnName(column: Int): String = if (column == 0) "" else SecretsBundle.message(columns[column - 1])

    override fun getColumnClass(column: Int): Class<*> = if (column == 0) java.lang.Boolean::class.java else String::class.java

    override fun isCellEditable(row: Int, column: Int) = column == 0 && enabled(rows[row])

    override fun getValueAt(row: Int, column: Int): Any = if (column == 0) selected(rows[row]) else cells(rows[row])[column - 1]

    override fun setValueAt(value: Any?, row: Int, column: Int) {
        if (column != 0 || !enabled(rows[row])) return
        rows = rows.toMutableList().also { it[row] = withSelected(it[row], value == true) }
        onChange()
    }

    fun table(): JComponent = JBScrollPane(JBTable(this).apply {
        columnModel.getColumn(0).maxWidth = JBUI.scale(40)
        setShowGrid(false)
    }).apply { preferredSize = JBUI.size(620, 240) }
}

private fun envLabel(env: String?): String = env ?: SecretsBundle.message("devvars.env.top")

/** Loads [source]'s keys off the EDT and hands them to [done] on the EDT (or the error message to [failed]). */
private fun loadKeys(dialog: DialogWrapper, source: LocalDevSource, done: (List<CloudflareSync.SourceKey>) -> Unit, failed: (String) -> Unit) {
    ApplicationManager.getApplication().executeOnPooledThread {
        val keys = runCatching { source.source.keys() }
        ApplicationManager.getApplication().invokeLater({
            if (dialog.isDisposed) return@invokeLater
            keys.onSuccess(done).onFailure { failed((it as? SecretProviderException)?.message ?: it.message ?: it.javaClass.simpleName) }
        }, ModalityState.any())
    }
}

/** Reads values under a modal progress (the source is a network service). */
private fun readUnderProgress(project: Project, source: LocalDevSource): (Set<String>) -> Map<String, SecretValue> = { keys ->
    ProgressManager.getInstance().runProcessWithProgressSynchronously(
        ThrowableComputable<Map<String, SecretValue>, SecretProviderException> { source.source.values(keys) },
        SecretsBundle.message("devvars.reading", source.label), true, project,
    )
}

/**
 * *Fill .dev.vars from Secret Manager…*: choose the Wrangler environment and how (references in `.env`, preferred; values in
 * `.dev.vars`), see the names of `secrets.required` (or every key of the bound environment) against the file, tick what to write.
 * No value is shown; they are read only when the values are written ([DevVarsFill.run]).
 */
class FillDevVarsDialog(
    private val project: Project,
    private val directory: Path,
    private val model: WranglerModel,
    initialEnv: String?,
    private val source: LocalDevSource,
) : DialogWrapper(project) {
    private val environments = model.environments
    private val envCombo = ComboBox(environments.toTypedArray()).apply {
        renderer = SimpleListCellRenderer.create("") { envLabel(it) }
        selectedItem = environments.firstOrNull { it == initialEnv } ?: environments.firstOrNull()
    }
    private val references = JBRadioButton()
    private val values = JBRadioButton()
    private val gitignore = JBCheckBox()
    private val status = JBLabel()
    private val modeComment = JBLabel()
    private var keys: List<CloudflareSync.SourceKey>? = null
    private val table = TickTableModel<DevVarsFill.Row>(
        listOf("devvars.column.name", "devvars.column.action"),
        { listOf(EnvNames.display(it.name), describe(it)) }, { it.enabled }, { it.selected }, { row, on -> row.copy(selected = on) }, { updateStatus() },
    )

    init {
        title = SecretsBundle.message("devvars.title")
        setOKButtonText(SecretsBundle.message("devvars.ok"))
        ButtonGroup().apply { add(references); add(values) }
        envCombo.addActionListener { refresh(resetMode = true) }
        references.addActionListener { refresh(resetMode = false) }
        values.addActionListener { refresh(resetMode = false) }
        init()
        isOKActionEnabled = false
        status.text = SecretsBundle.message("devvars.loading", source.label)
        refresh(resetMode = true)
        loadKeys(this, source, { keys = it; refresh(resetMode = false) }, { status.text = it })
    }

    private fun env(): String? = envCombo.selectedItem as String?

    private fun mode() = if (values.isSelected) DevVarsFill.Mode.VALUES else DevVarsFill.Mode.REFERENCES

    override fun createCenterPanel(): JComponent = panel {
        row(SecretsBundle.message("devvars.source")) { label(source.label) }
        row(SecretsBundle.message("devvars.env")) { cell(envCombo).align(AlignX.FILL) }
        row { cell(references) }
        row { cell(values) }
        row { cell(modeComment) }
        row { cell(table.table()).align(Align.FILL) }.resizableRow()
        row { cell(gitignore) }
        row { cell(status) }
        row { comment(SecretsBundle.message("devvars.note"), maxLineLength = 100) }
    }

    private fun refresh(resetMode: Boolean) {
        val env = env()
        val devVars = WranglerLocalDev.loadedDevVars(directory, env)
        references.text = SecretsBundle.message("devvars.mode.references", WranglerLocalDev.dotEnvName(env))
        values.text = SecretsBundle.message("devvars.mode.values", WranglerLocalDev.devVarsName(env))
        // With a .dev.vars file, Wrangler doesn't read .env (nor the process): references there would never be used
        references.isEnabled = devVars == null
        if (resetMode || (devVars != null && references.isSelected) || (!references.isSelected && !values.isSelected)) {
            if (devVars == null) references.isSelected = true else values.isSelected = true
        }
        modeComment.text = when {
            devVars != null -> SecretsBundle.message("devvars.mode.devvars.exists", devVars.fileName.toString())
            mode() == DevVarsFill.Mode.VALUES -> SecretsBundle.message("devvars.mode.values.warning")
            else -> SecretsBundle.message("devvars.mode.references.comment")
        }
        val target = directory.resolve(DevVarsFill.targetName(mode(), env))
        val needsIgnore = mode() == DevVarsFill.Mode.VALUES && DevVarsFill.needsGitignore(project, target)
        gitignore.text = SecretsBundle.message("devvars.gitignore", WranglerLocalDev.DEV_VARS_PATTERN)
        gitignore.isVisible = needsIgnore
        gitignore.isSelected = needsIgnore
        val known = keys ?: return
        val names = model.worker(env)?.required?.map { it.value }?.filter { it.isNotBlank() }.orEmpty()
        table.rows = DevVarsFill.rows(names, known, DevVarsFill.existingNames(target, project))
        isOKActionEnabled = true
        updateStatus()
    }

    private fun describe(row: DevVarsFill.Row): String = when {
        row.problem != null -> SecretsBundle.message("devvars.row.problem", row.problem)
        row.action == DevVarsFill.Action.ADD -> SecretsBundle.message(if (row.selected) "devvars.row.add" else "devvars.row.skip")
        else -> SecretsBundle.message(if (row.selected) "devvars.row.overwrite" else "devvars.row.keep")
    }

    private fun updateStatus() {
        val rows = table.rows
        if (rows.isEmpty()) {
            status.text = SecretsBundle.message("devvars.nothing", source.label)
            return
        }
        val chosen = rows.filter { it.selected && it.enabled }
        status.text = SecretsBundle.message(
            "devvars.summary", chosen.count { it.action == DevVarsFill.Action.ADD }, chosen.count { it.action == DevVarsFill.Action.OVERWRITE },
            DevVarsFill.targetName(mode(), env()),
        )
    }

    override fun doOKAction() {
        val rows = table.rows
        if (rows.none { it.selected && it.enabled }) {
            setErrorText(SecretsBundle.message("devvars.nothing.selected"))
            return
        }
        val mode = mode()
        val report = try {
            DevVarsFill.run(
                project, directory, env(), mode, rows, source, gitignore.isVisible && gitignore.isSelected,
                confirmPlaintext = { count, file ->
                    Messages.showYesNoDialog(
                        project, SecretsBundle.message("devvars.plaintext.message", count, file), SecretsBundle.message("devvars.title"),
                        SecretsBundle.message("devvars.ok"), Messages.getCancelButton(), Messages.getWarningIcon(),
                    ) == Messages.YES
                },
                confirmProduction = {
                    Messages.showYesNoDialog(
                        project, SecretsBundle.message("devvars.prod.message", source.scope.environment), SecretsBundle.message("prod.guard.title"),
                        SecretsBundle.message("devvars.ok"), Messages.getCancelButton(), Messages.getWarningIcon(),
                    ) == Messages.YES
                },
                readValues = readUnderProgress(project, source),
            )
        } catch (e: SecretProviderException) {
            DevVarsFill.Report(DevVarsFill.targetName(mode, env()), refused = SecretsBundle.message("devvars.read.failed", source.label, e.message.orEmpty()))
        }
        // A declined confirmation keeps the dialog open
        if (report.cancelled) return
        super.doOKAction()
        notify(project, report)
        if (mode == DevVarsFill.Mode.REFERENCES && report.written.isNotEmpty()) {
            LocalFileSystem.getInstance().refreshAndFindFileByNioFile(directory.resolve(report.file))?.let { FileEditorManager.getInstance(project).openFile(it, true) }
        }
    }

    companion object {
        fun notify(project: Project, report: DevVarsFill.Report) {
            val extra = listOfNotNull(
                report.gitignore?.let { SecretsBundle.message("devvars.gitignore.added", it.fileName.toString()) },
                report.failed.takeIf { it.isNotEmpty() }?.entries?.joinToString("\n") { "${it.key}: ${it.value}" },
            ).joinToString("\n")
            when {
                report.refused != null -> SecretsNotifications.error(project, SecretsBundle.message("devvars.refused.title", report.file), report.refused)
                report.failed.isNotEmpty() -> SecretsNotifications.error(project, SecretsBundle.message("devvars.done", report.written.size, report.file), extra)
                else -> SecretsNotifications.info(project, SecretsBundle.message("devvars.done", report.written.size, report.file), extra)
            }
        }

        /** Opens the dialog for the Wrangler file at [wranglerFile] (or tells why it can't). */
        fun open(project: Project, wranglerFile: com.intellij.openapi.vfs.VirtualFile, env: String? = null) {
            val model = PsiManager.getInstance(project).findFile(wranglerFile)?.let(WranglerModel::of)
            val directory = wranglerFile.parent?.let { runCatching { it.toNioPath() }.getOrNull() }
            val source = LocalDevSource.bound(project)
            when {
                model == null || directory == null -> SecretsNotifications.error(project, SecretsBundle.message("devvars.title"), SecretsBundle.message("devvars.no.model"))
                source == null -> SecretsNotifications.error(project, SecretsBundle.message("devvars.title"), SecretsBundle.message("devvars.no.source"))
                else -> FillDevVarsDialog(project, directory, model, env, source).show()
            }
        }
    }
}

/**
 * *Seed Local Secrets Store…*: the `secrets_store_secrets` bindings of a Wrangler environment, each with the bound environment's
 * key of the same name, written into Miniflare's local Secrets Store by the project's Wrangler ([LocalSecretsStoreSeed]).
 */
class SeedLocalSecretsStoreDialog(
    private val project: Project,
    private val config: Path,
    private val model: WranglerModel,
    private val source: LocalDevSource,
) : DialogWrapper(project) {
    private val environments = model.environments
    private val envCombo = ComboBox(environments.toTypedArray()).apply { renderer = SimpleListCellRenderer.create("") { envLabel(it) } }
    private val gitignore = JBCheckBox(SecretsBundle.message("devvars.gitignore", WranglerLocalDev.STATE_PATTERN))
    private val status = JBLabel()
    private var keys: List<CloudflareSync.SourceKey>? = null
    private val table = TickTableModel<LocalSecretsStoreSeed.Row>(
        listOf("seed.column.binding", "seed.column.store", "seed.column.secret", "devvars.column.action"),
        { listOf(it.binding, it.storeId, it.secretName, it.problem?.let { p -> SecretsBundle.message("devvars.row.problem", p) } ?: SecretsBundle.message(if (it.selected) "seed.row.seed" else "devvars.row.skip")) },
        { it.enabled }, { it.selected }, { row, on -> row.copy(selected = on) }, {},
    )
    private val stateFile: Path get() = config.parent.resolve(".wrangler").resolve("state").resolve("v3")

    init {
        title = SecretsBundle.message("seed.title")
        setOKButtonText(SecretsBundle.message("seed.ok"))
        envCombo.addActionListener { refresh() }
        init()
        isOKActionEnabled = false
        val needsIgnore = DevVarsFill.needsGitignore(project, stateFile)
        gitignore.isVisible = needsIgnore
        gitignore.isSelected = needsIgnore
        status.text = SecretsBundle.message("devvars.loading", source.label)
        loadKeys(this, source, { keys = it; refresh() }, { status.text = it })
    }

    override fun createCenterPanel(): JComponent = panel {
        row(SecretsBundle.message("devvars.source")) { label(source.label) }
        row(SecretsBundle.message("devvars.env")) { cell(envCombo).align(AlignX.FILL) }
        row { cell(table.table()).align(Align.FILL) }.resizableRow()
        row { cell(gitignore) }
        row { cell(status) }
        row { comment(SecretsBundle.message("seed.note"), maxLineLength = 100) }
    }

    private fun refresh() {
        val known = keys ?: return
        val env = envCombo.selectedItem as String?
        table.rows = LocalSecretsStoreSeed.rows(model.bindings.filter { it.env == env }, known)
        isOKActionEnabled = true
        status.text = if (table.rows.isEmpty()) SecretsBundle.message("seed.nothing") else ""
    }

    override fun doOKAction() {
        val rows = table.rows
        if (rows.none { it.selected && it.enabled }) {
            setErrorText(SecretsBundle.message("devvars.nothing.selected"))
            return
        }
        if (cz.xprees.secrets.core.resolve.ProdGuard.needsConfirmation(project, source.scope.environment) &&
            Messages.showYesNoDialog(
                project, SecretsBundle.message("devvars.prod.message", source.scope.environment), SecretsBundle.message("prod.guard.title"),
                SecretsBundle.message("seed.ok"), Messages.getCancelButton(), Messages.getWarningIcon(),
            ) != Messages.YES
        ) {
            return
        }
        val report = try {
            ProgressManager.getInstance().runProcessWithProgressSynchronously(
                ThrowableComputable<LocalSecretsStoreSeed.Report, RuntimeException> {
                    LocalSecretsStoreSeed.run(project, config, rows, source, confirmProduction = { true })
                },
                SecretsBundle.message("seed.progress", rows.count { it.selected && it.enabled }), true, project,
            )
        } catch (e: com.intellij.openapi.progress.ProcessCanceledException) {
            return
        }
        var ignoreRefused: String? = null
        val ignored = if (gitignore.isVisible && gitignore.isSelected && report.written.isNotEmpty()) {
            try {
                DevVarsFill.addIgnorePattern(project, stateFile, WranglerLocalDev.STATE_PATTERN)
            } catch (e: cz.xprees.secrets.core.io.UnsafeProjectFileException) {
                ignoreRefused = e.message
                null
            }
        } else {
            null
        }
        super.doOKAction()
        val extra = listOfNotNull(
            ignored?.let { SecretsBundle.message("devvars.gitignore.added", it.fileName.toString()) },
            ignoreRefused,
            report.failed.takeIf { it.isNotEmpty() }?.entries?.joinToString("\n") { "${it.key}: ${it.value}" },
        ).joinToString("\n")
        when {
            report.refused != null -> SecretsNotifications.error(project, SecretsBundle.message("seed.refused.title"), report.refused)
            report.failed.isNotEmpty() || ignoreRefused != null -> SecretsNotifications.error(project, SecretsBundle.message("seed.done", report.written.size), extra)
            else -> SecretsNotifications.info(project, SecretsBundle.message("seed.done", report.written.size), extra)
        }
    }

    companion object {
        fun open(project: Project, wranglerFile: com.intellij.openapi.vfs.VirtualFile) {
            val model = PsiManager.getInstance(project).findFile(wranglerFile)?.let(WranglerModel::of)
            val config = runCatching { wranglerFile.toNioPath() }.getOrNull()
            val source = LocalDevSource.bound(project)
            when {
                model == null || config == null -> SecretsNotifications.error(project, SecretsBundle.message("seed.title"), SecretsBundle.message("devvars.no.model"))
                model.bindings.isEmpty() -> SecretsNotifications.error(project, SecretsBundle.message("seed.title"), SecretsBundle.message("seed.no.bindings"))
                source == null -> SecretsNotifications.error(project, SecretsBundle.message("seed.title"), SecretsBundle.message("devvars.no.source"))
                else -> SeedLocalSecretsStoreDialog(project, config, model, source).show()
            }
        }
    }
}
