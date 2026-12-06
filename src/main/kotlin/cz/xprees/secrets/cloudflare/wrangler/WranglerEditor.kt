package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.codeInsight.completion.CompletionContributor
import com.intellij.codeInsight.completion.CompletionParameters
import com.intellij.codeInsight.completion.CompletionResultSet
import com.intellij.codeInsight.daemon.GutterIconNavigationHandler
import com.intellij.codeInsight.daemon.LineMarkerInfo
import com.intellij.codeInsight.daemon.LineMarkerProvider
import com.intellij.codeInsight.navigation.actions.GotoDeclarationHandler
import com.intellij.codeInsight.lookup.LookupElementBuilder
import com.intellij.codeInspection.InspectionManager
import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.LocalQuickFix
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.popup.JBPopupFactory
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiFile
import com.intellij.psi.impl.FakePsiElement
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.SecretsIcons
import cz.xprees.secrets.cloudflare.CloudflareGrammar
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.cloudflare.DotEnvSyncSource
import cz.xprees.secrets.cloudflare.ProviderSyncSource
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.DotEnvMove
import cz.xprees.secrets.run.SecretsNotifications
import cz.xprees.secrets.ui.secrets.NewSecretDialog
import cz.xprees.secrets.ui.secrets.SyncToCloudflareDialog
import cz.xprees.secrets.ui.toolwindow.SecretLocation
import cz.xprees.secrets.ui.toolwindow.SecretsToolWindowFactory
import javax.swing.Icon

/** Looks Wrangler names up in a [CloudflareIndex.Snapshot]. Pure lookups in loaded data: no I/O. */
object WranglerLookup {
    class StoreMatch(val account: CloudflareIndex.Account, val store: CloudflareIndex.Store) {
        val environment get() = CloudflareGrammar.environment(CloudflareGrammar.STORE, store.id)
        val label get() = "${CloudflareGrammar.STORE}:${store.name}"

        fun location(key: String? = null) = SecretLocation(account.connection.id, account.id, environment, "/", key)
    }

    class WorkerMatch(val account: CloudflareIndex.Account, val script: String) {
        val environment get() = CloudflareGrammar.environment(CloudflareGrammar.WORKER, script)

        fun location(key: String? = null) = SecretLocation(account.connection.id, account.id, environment, "/", key)
    }

    fun stores(snapshot: CloudflareIndex.Snapshot, accountId: String?): List<StoreMatch> =
        snapshot.accounts(accountId).flatMap { account -> account.stores.map { StoreMatch(account, it) } }

    /** The store a binding's `store_id` names (store IDs are unique across accounts). */
    fun store(snapshot: CloudflareIndex.Snapshot, accountId: String?, storeId: String): StoreMatch? =
        stores(snapshot, accountId).firstOrNull { it.store.id.equals(storeId.trim(), ignoreCase = true) }

    /** Whether every account the file means listed its stores, so a store ID none of them has is really unknown. */
    fun storesKnown(snapshot: CloudflareIndex.Snapshot, accountId: String?): Boolean =
        snapshot.accounts(accountId).let { accounts -> accounts.isNotEmpty() && accounts.all { it.storesReadable } }

    /** The accounts that have the Worker [script]. */
    fun workers(snapshot: CloudflareIndex.Snapshot, accountId: String?, script: String?): List<WorkerMatch> =
        if (script.isNullOrBlank()) emptyList() else snapshot.accounts(accountId).filter { script in it.workers }.map { WorkerMatch(it, script) }
}

/**
 * Completion in Wrangler files: `store_id` (the stores of the Cloudflare connections, with their names), `secret_name` (the names
 * in the binding's store, else in every store) and `secrets.required` (the names the Worker has in Cloudflare). From the loaded
 * [CloudflareIndex] only.
 */
class WranglerCompletionContributor : CompletionContributor(), DumbAware {
    override fun fillCompletionVariants(parameters: CompletionParameters, result: CompletionResultSet) {
        if (!WranglerModel.isWranglerFile(parameters.originalFile.name)) return
        val model = WranglerModel.of(parameters.position.containingFile) ?: return
        val hit = model.hitAt(parameters.position) ?: return
        val snapshot = CloudflareIndex.getInstance(parameters.originalFile.project).current() ?: return
        val item = hit.item
        val start = item.element.textRange.startOffset + item.valueRange.startOffset
        val prefix = parameters.position.containingFile.text.substring(start, parameters.offset.coerceAtLeast(start))
        val matching = result.withPrefixMatcher(prefix)
        when (hit) {
            is WranglerModel.StoreIdHit -> WranglerLookup.stores(snapshot, hit.binding.accountId).forEach { match ->
                matching.addElement(
                    LookupElementBuilder.create(match.store.id).withIcon(SecretsIcons.CLOUDFLARE)
                        .withTailText("  ${match.store.name}", true).withTypeText(match.account.name, true)
                        .withLookupString(match.store.name),
                )
            }
            is WranglerModel.SecretNameHit -> {
                val storeId = hit.binding.storeId?.value?.takeUnless { it.contains(DUMMY) }
                val bound = storeId?.let { WranglerLookup.store(snapshot, hit.binding.accountId, it) }
                for (match in bound?.let(::listOf) ?: WranglerLookup.stores(snapshot, hit.binding.accountId)) {
                    match.store.secrets.orEmpty().sorted().forEach { name ->
                        matching.addElement(LookupElementBuilder.create(name).withIcon(SecretsIcons.CLOUDFLARE).withTypeText(match.label, true))
                    }
                }
            }
            is WranglerModel.RequiredHit -> {
                val index = CloudflareIndex.getInstance(parameters.originalFile.project)
                val taken = hit.worker.required.filter { it !== hit.item }.map { it.value }.toSet()
                for (match in WranglerLookup.workers(snapshot, hit.worker.accountId, hit.worker.script)) {
                    index.workerSecrets(match.account, match.script).orEmpty().filter { it !in taken }.sorted().forEach { name ->
                        matching.addElement(LookupElementBuilder.create(name).withIcon(SecretsIcons.CLOUDFLARE).withTypeText(match.environment, true))
                    }
                }
            }
            is WranglerModel.WorkerNameHit -> snapshot.accounts(hit.worker.accountId).forEach { account ->
                account.workers.forEach { script ->
                    matching.addElement(LookupElementBuilder.create(script).withIcon(SecretsIcons.CLOUDFLARE).withTypeText(account.name, true))
                }
            }
        }
    }

    private companion object {
        const val DUMMY = "IntellijIdeaRulezzz"
    }
}

/**
 * Wrangler files: a `secret_name` its store doesn't have, a `store_id` no account has, and a `secrets.required` name the Worker
 * doesn't have in Cloudflare. Only from what [CloudflareIndex] has loaded, and only where a connection could list the place:
 * without a Cloudflare connection (or permission), nothing is reported. Never sends a request itself.
 */
class WranglerSecretsInspection : LocalInspectionTool() {
    override fun checkFile(file: PsiFile, manager: InspectionManager, isOnTheFly: Boolean): Array<ProblemDescriptor>? {
        if (!WranglerModel.isWranglerFile(file.name)) return null
        val model = WranglerModel.of(file) ?: return null
        val index = CloudflareIndex.getInstance(file.project)
        val snapshot = index.current() ?: return null
        val problems = mutableListOf<ProblemDescriptor>()
        fun report(item: WranglerModel.Item, message: String, vararg fixes: LocalQuickFix) {
            if (item.valueRange.isEmpty) return
            problems += manager.createProblemDescriptor(
                item.element, item.valueRange, message, ProblemHighlightType.GENERIC_ERROR_OR_WARNING, isOnTheFly, *fixes,
            )
        }
        val wranglerFile = file.virtualFile
        for (binding in model.bindings) {
            val storeId = binding.storeId ?: continue
            if (storeId.value.isBlank()) continue
            val store = WranglerLookup.store(snapshot, binding.accountId, storeId.value)
            if (store == null) {
                if (WranglerLookup.storesKnown(snapshot, binding.accountId)) {
                    report(storeId, SecretsBundle.message("wrangler.inspection.unknown.store", storeId.value))
                }
                continue
            }
            val name = binding.secretName ?: continue
            val secrets = store.store.secrets ?: continue
            if (name.value.isBlank() || name.value in secrets) continue
            val target = store.account.target(store.environment, store.label)
            report(
                name,
                SecretsBundle.message("wrangler.inspection.missing.store", name.value, store.store.name),
                CreateCloudflareSecretFix(name.value, target),
                SyncToCloudflareFix(target, wranglerFile),
            )
        }
        for (worker in model.workers) {
            if (worker.required.isEmpty()) continue
            val matches = WranglerLookup.workers(snapshot, worker.accountId, worker.script)
            if (matches.isEmpty()) continue
            val known = matches.map { it to index.workerSecrets(it.account, it.script) }
            // Missing only when every listed Worker of that name lacks it (and all of them are loaded)
            if (known.any { it.second == null }) continue
            for (item in worker.required) {
                if (item.value.isBlank() || known.any { item.value in it.second!! }) continue
                val match = matches.first()
                val target = match.account.target(match.environment, match.environment)
                report(
                    item,
                    SecretsBundle.message("wrangler.inspection.missing.worker", item.value, match.script),
                    CreateCloudflareSecretFix(item.value, target),
                    SyncToCloudflareFix(target, wranglerFile),
                )
            }
        }
        return problems.toTypedArray()
    }
}

/** *Create Secret in Cloudflare…*: the New Secret dialog for the store or Worker, with the name filled in; the value is typed there. */
class CreateCloudflareSecretFix(private val name: String, private val target: CloudflareSync.Target) : LocalQuickFix {
    override fun getFamilyName(): String = SecretsBundle.message("wrangler.fix.create.family")

    override fun getName(): String = SecretsBundle.message("wrangler.fix.create", name, target.label)

    override fun startInWriteAction(): Boolean = false

    override fun generatePreview(project: Project, previewDescriptor: ProblemDescriptor) = com.intellij.codeInsight.intention.preview.IntentionPreviewInfo.EMPTY

    override fun applyFix(project: Project, descriptor: ProblemDescriptor) {
        val connection = SecretsAppSettings.getInstance().connections.firstOrNull { it.id == target.connection.id } ?: return
        NewSecretDialog(project, connection, target.accountId, listOf(target.environment), target.environment, "/", key = name) { location, _ ->
            CloudflareIndex.getInstance(project).invalidate()
            SecretsToolWindowFactory.select(project, location)
        }.show()
    }
}

/**
 * *Sync to Cloudflare…*: the sync dialog aimed at the store or Worker, with values from the `.dev.vars` / `.env` files next to the
 * Wrangler file or the project's bound environment (a chooser when there are several).
 */
class SyncToCloudflareFix(private val target: CloudflareSync.Target, private val wranglerFile: VirtualFile?) : LocalQuickFix {
    override fun getFamilyName(): String = SecretsBundle.message("wrangler.fix.sync.family")

    override fun getName(): String = SecretsBundle.message("wrangler.fix.sync", target.label)

    override fun startInWriteAction(): Boolean = false

    override fun generatePreview(project: Project, previewDescriptor: ProblemDescriptor) = com.intellij.codeInsight.intention.preview.IntentionPreviewInfo.EMPTY

    override fun applyFix(project: Project, descriptor: ProblemDescriptor) {
        val sources = sources(project, wranglerFile)
        when (sources.size) {
            0 -> SecretsNotifications.error(project, SecretsBundle.message("wrangler.fix.sync.none.title"), SecretsBundle.message("wrangler.fix.sync.none"))
            1 -> open(project, sources.single())
            else -> JBPopupFactory.getInstance().createPopupChooserBuilder(sources)
                .setTitle(SecretsBundle.message("wrangler.fix.sync.choose"))
                .setRenderer(com.intellij.ui.SimpleListCellRenderer.create("") { it.label })
                .setItemChosenCallback { open(project, it) }
                .createPopup().showCenteredInCurrentWindow(project)
        }
    }

    private fun open(project: Project, source: CloudflareSync.SyncSource) {
        val connection = SecretsAppSettings.getInstance().connections.firstOrNull { it.id == target.connection.id } ?: return
        SyncToCloudflareDialog(project, source, target.copy(connection = connection)) { CloudflareIndex.getInstance(project).invalidate() }.show()
    }

    companion object {
        /** Where values can come from: `.dev.vars*` and `.env*` files beside [wranglerFile] (not templates), then the bound environment. */
        fun sources(project: Project, wranglerFile: VirtualFile?): List<CloudflareSync.SyncSource> {
            val files = wranglerFile?.parent?.children.orEmpty()
                .filter { !it.isDirectory && (isDevVars(it.name) || DotEnvMove.canMove(it.name)) }
                .sortedWith(compareBy({ !isDevVars(it.name) }, { it.name }))
                .mapNotNull { file ->
                    val document = FileDocumentManager.getInstance().getDocument(file) ?: return@mapNotNull null
                    DotEnvSyncSource(project, file.name) { ReadAction.compute<String, RuntimeException> { document.text } }
                }
            val bound = SecretBindingService.getInstance(project).boundProvider()?.takeIf { it.readsValues }?.let { provider ->
                val binding = SecretBindingService.getInstance(project).bindingOrNull(provider) ?: return@let null
                binding.scope?.let { ProviderSyncSource(binding.connection, it) }
            }
            return files + listOfNotNull(bound)
        }

        fun isDevVars(name: String) = name == ".dev.vars" || name.startsWith(".dev.vars.")
    }
}

/** A place in the Secrets tool window as a navigation target: Ctrl+click / Go to Declaration selects it there. */
class ToolWindowTarget(private val anchor: PsiElement, val location: SecretLocation, private val label: String) : FakePsiElement() {
    override fun getParent(): PsiElement = anchor

    override fun getName(): String = label

    override fun getPresentableText(): String = label

    override fun getIcon(open: Boolean): Icon = SecretsIcons.CLOUDFLARE

    override fun canNavigate(): Boolean = true

    override fun canNavigateToSource(): Boolean = false

    override fun navigate(requestFocus: Boolean) = SecretsToolWindowFactory.select(anchor.project, location)
}

/** Ctrl+click on `store_id`, `secret_name`, a `secrets.required` name or the Worker's `name`: selects it in the Secrets tool window. */
class WranglerGotoDeclarationHandler : GotoDeclarationHandler {
    override fun getGotoDeclarationTargets(sourceElement: PsiElement?, offset: Int, editor: Editor?): Array<PsiElement>? {
        val element = sourceElement ?: return null
        val file = element.containingFile ?: return null
        if (!WranglerModel.isWranglerFile(file.name)) return null
        val hit = WranglerModel.of(file)?.hitAt(element) ?: return null
        val snapshot = CloudflareIndex.getInstance(file.project).current() ?: return null
        val target = target(hit, snapshot) ?: return null
        return arrayOf(ToolWindowTarget(element, target.first, target.second))
    }

    companion object {
        /** Where [hit] is in the tool window, and how to call it. */
        fun target(hit: WranglerModel.Hit, snapshot: CloudflareIndex.Snapshot): Pair<SecretLocation, String>? = when (hit) {
            is WranglerModel.StoreIdHit -> WranglerLookup.store(snapshot, hit.binding.accountId, hit.item.value)?.let { it.location() to it.label }
            is WranglerModel.SecretNameHit -> hit.binding.storeId?.let { WranglerLookup.store(snapshot, hit.binding.accountId, it.value) }
                ?.takeIf { it.store.secrets?.contains(hit.item.value) != false }
                ?.let { it.location(hit.item.value) to "${it.label}/${hit.item.value}" }
            is WranglerModel.RequiredHit -> WranglerLookup.workers(snapshot, hit.worker.accountId, hit.worker.script).firstOrNull()
                ?.let { it.location(hit.item.value) to "${it.environment}/${hit.item.value}" }
            is WranglerModel.WorkerNameHit -> WranglerLookup.workers(snapshot, hit.worker.accountId, hit.worker.script).firstOrNull()
                ?.let { it.location() to it.environment }
        }
    }
}

/**
 * A gutter icon on a Worker's `name` (top level and `[env.<name>]`) that Cloudflare has: how many secrets the Worker has there;
 * a click selects it in the Secrets tool window. Registered per language (TOML, JSON).
 */
class WranglerLineMarkerProvider : LineMarkerProvider, DumbAware {
    override fun getLineMarkerInfo(element: PsiElement): LineMarkerInfo<*>? {
        if (element.firstChild != null) return null
        val parent = element.parent ?: return null
        val file = element.containingFile ?: return null
        if (!WranglerModel.isWranglerFile(file.name)) return null
        val hit = WranglerModel.of(file)?.hitAt(element) as? WranglerModel.WorkerNameHit ?: return null
        if (hit.item.element != parent && hit.item.element != element) return null
        val project = file.project
        val index = CloudflareIndex.getInstance(project)
        val snapshot = index.current() ?: return null
        val match = WranglerLookup.workers(snapshot, hit.worker.accountId, hit.worker.script).firstOrNull() ?: return null
        val count = index.workerSecrets(match.account, match.script)?.size
        val tooltip = if (count == null) {
            SecretsBundle.message("wrangler.marker.worker", match.script, match.account.name)
        } else {
            SecretsBundle.message("wrangler.marker.worker.count", match.script, match.account.name, count)
        }
        val location = match.location()
        return LineMarkerInfo(
            element, element.textRange, SecretsIcons.CLOUDFLARE, { tooltip },
            GutterIconNavigationHandler<PsiElement> { _, _ -> SecretsToolWindowFactory.select(project, location) },
            GutterIconRenderer.Alignment.RIGHT, { tooltip },
        )
    }
}
