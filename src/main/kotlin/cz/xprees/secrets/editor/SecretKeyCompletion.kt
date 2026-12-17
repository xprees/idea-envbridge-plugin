package cz.xprees.secrets.editor

import com.intellij.codeInsight.AutoPopupController
import com.intellij.codeInsight.completion.CompletionContributor
import com.intellij.codeInsight.completion.CompletionParameters
import com.intellij.codeInsight.completion.CompletionResultSet
import com.intellij.codeInsight.completion.InsertHandler
import com.intellij.codeInsight.completion.PlainPrefixMatcher
import com.intellij.codeInsight.completion.PrioritizedLookupElement
import com.intellij.codeInsight.editorActions.TypedHandlerDelegate
import com.intellij.codeInsight.lookup.LookupElement
import com.intellij.codeInsight.lookup.LookupElementBuilder
import com.intellij.icons.AllIcons
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.psi.PsiFile
import com.intellij.ui.JBColor
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.SecretsIcons
import cz.xprees.secrets.core.model.SecretOrigin
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.EnvReferences
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.settings.SecretsAppSettings

/**
 * Completes secret keys wherever code reads an environment variable (`System.getenv("…")`, `process.env.…`,
 * `os.environ["…"]`, `os.Getenv("…")`, `${…}`, …) and after `infisical://`, in every language; in `.env` files the schemes
 * themselves (`infisical://`, `doppler://`, …) in a binding comment (`KEY= # …`) or as the value; inside `op://` and `vault://`
 * references the vault / mount, items / path segments and fields as their grammar writes them. Names and keys only.
 */
class SecretKeyCompletionContributor : CompletionContributor(), DumbAware {
    override fun fillCompletionVariants(parameters: CompletionParameters, result: CompletionResultSet) {
        val editor = parameters.editor
        if (DotEnvLines.isDotEnv(parameters.originalFile.name)) {
            // `KEY= # inf…` (a binding comment) or `KEY=inf…`: the schemes of the providers that can be read
            EnvReferences.schemeCompletion(linePrefix(editor, parameters.offset))?.let { (place, typed) ->
                val matching = result.withPrefixMatcher(PlainPrefixMatcher(typed, true))
                schemeElements(parameters.originalFile.project).forEach(matching::addElement)
                // In a binding comment the file's other words (values, names) aren't what goes there
                if (place == EnvReferences.SchemePlace.COMMENT) {
                    result.stopHere()
                    return
                }
            }
        }
        EnvReferences.referenceCompletion(linePrefix(editor, parameters.offset), EditorReferences.schemes())?.let { (scheme, context) ->
            val snapshot = EditorReferences.snapshot(parameters.originalFile) ?: return
            if (scheme.equals(snapshot.scheme, ignoreCase = true)) {
                completeReference(context, snapshot, result)
                // Inside a reference, words of the file aren't names of secrets
                result.stopHere()
            }
            return
        }
        val prefix = EnvReferences.completionPrefix(linePrefix(editor, parameters.offset), EditorReferences.schemes()) ?: return
        val snapshot = EditorReferences.snapshot(parameters.originalFile) ?: return
        val matching = result.withPrefixMatcher(prefix)
        val linePrefix = linePrefix(editor, parameters.offset)
        // Inside a reference: what is typed before the key (environment prefix and folders)
        val typed = EditorReferences.schemes().firstNotNullOfOrNull { scheme ->
            Regex("(?i)\\b${Regex.escape(scheme)}://(?:([A-Za-z0-9_.\\-]+):)?((?:[^\\s\"'?/:]+/)*)[A-Za-z0-9_.\\-]*$").find(linePrefix)
        }
        val typedEnvironment = typed?.groupValues?.get(1)?.takeIf { it.isNotEmpty() }
        val typedFolder = typed?.groupValues?.get(2)?.trimEnd('/')?.let { if (it.isEmpty()) null else "/$it" }
        val inBoundEnvironment = typedEnvironment == null || typedEnvironment == snapshot.boundEnvironment
        if (typed != null && typedFolder != null) {
            // infisical://workers/… : the keys of that folder only
            if (inBoundEnvironment) {
                snapshot.folders[typedFolder].orEmpty().values.forEach { info -> matching.addElement(keyElement(info.key, info.comment, typedFolder, snapshot)) }
            }
            return
        }
        // The root (what a bare reference reads), each key with its folder
        for (info in snapshot.environments[typedEnvironment ?: snapshot.boundEnvironment].orEmpty().values) {
            matching.addElement(keyElement(info.key, info.comment, "/", snapshot, typedEnvironment, info.origin == SecretOrigin.IMPORTED))
        }
        if (typed != null && inBoundEnvironment) {
            // Keys of the other folders, inserted with their folder: infisical://workers/KEY
            for ((folder, keys) in snapshot.folders) {
                if (folder == "/") continue
                keys.values.forEach { info -> matching.addElement(keyElement(info.key, info.comment, folder, snapshot, insertFolder = true)) }
            }
        }
        if (typed != null) return
        // Keys that exist only in other environments, so a typo and a missing secret look different
        val bound = snapshot.boundKeys.keys
        snapshot.environments.filterKeys { it != snapshot.boundEnvironment }.values.flatMap { it.keys }.toSet()
            .filter { it !in bound }
            .forEach { key ->
                matching.addElement(
                    LookupElementBuilder.create(key).withIcon(SecretsIcons.PROVIDER).withStrikeoutness(true)
                        .withTypeText(SecretsBundle.message("completion.other.environments", snapshot.coverage(key).joinToString()), true),
                )
            }
    }

    /**
     * Names inside a reference whose grammar completes them ([ReferenceCompletion]): projects as listed, folders and keys as the
     * keys index knows them (the bound project only; another project gets nothing, not a guess).
     */
    private fun completeReference(context: ReferenceCompletion, snapshot: KeysIndex.Snapshot, result: CompletionResultSet) {
        val grammar = SecretReference.grammarFor(snapshot.scheme)
        // Names may contain spaces (1Password): a plain, case-insensitive prefix match on what is typed
        val matching = result.withPrefixMatcher(PlainPrefixMatcher(context.prefix, true))
        when (context) {
            is ReferenceCompletion.Project -> snapshot.projectNames.forEachIndexed { index, name ->
                matching.addElement(
                    LookupElementBuilder.create(grammar.formatSegment(name)).withLookupString(name).withPresentableText(name).withIcon(SecretsIcons.PROVIDER)
                        .withBoldness(index == 0 && snapshot.namesProject(name))
                        .withTypeText(snapshot.connectionName, true),
                )
            }
            is ReferenceCompletion.Folder -> {
                val folders = if (context.project != null && !snapshot.namesProject(context.project)) {
                    // Another form of the bound project's paths (Vault with an environment layout: the full path), else nothing
                    fullPaths(snapshot, context.project).ifEmpty { return }
                } else {
                    snapshot.folders.keys
                }
                val parent = if (folders === snapshot.folders.keys) snapshot.canonicalFolder(context.parent) else SecretScope.normalizePath(context.parent)
                val below = if (parent == "/") "/" else "$parent/"
                folders.filter { it.startsWith(below) && it.length > below.length }
                    .map { it.substring(below.length).substringBefore('/') }
                    .distinct()
                    .forEach { segment ->
                        matching.addElement(
                            LookupElementBuilder.create(grammar.formatSegment(segment)).withLookupString(segment).withPresentableText(segment)
                                .withIcon(AllIcons.Nodes.Folder)
                                .withTailText("  $below$segment", true)
                                .withTypeText(snapshot.connectionName, true),
                        )
                    }
                if (context.alsoKeys && folders === snapshot.folders.keys) {
                    snapshot.keysOf(parent).values.forEach { info -> matching.addElement(referenceKeyElement(grammar, info, snapshot.boundEnvironment)) }
                }
            }
            is ReferenceCompletion.Key -> {
                var environment = snapshot.boundEnvironment
                val keys = if (context.project != null && !snapshot.namesProject(context.project)) {
                    // A full path into the bound project (Vault with an environment layout), as the index names it
                    val indexed = snapshot.indexed(SecretReference(snapshot.scheme, null, path = context.folder, projectId = context.project))
                    if (indexed.projectId == null || !snapshot.namesProject(indexed.projectId) || indexed.connectionId != null) return
                    environment = indexed.environment ?: snapshot.boundEnvironment
                    when {
                        environment == snapshot.boundEnvironment -> indexed.path?.let(snapshot::keysOf) ?: snapshot.boundKeys
                        indexed.path == null -> snapshot.environments[environment] ?: return
                        else -> return
                    }
                } else {
                    context.folder?.let(snapshot::keysOf) ?: snapshot.boundKeys
                }
                for (info in keys.values) matching.addElement(referenceKeyElement(grammar, info, environment))
            }
        }
    }

    /** A key inside a reference, as the grammar writes it, with its folder and comment shown. */
    private fun referenceKeyElement(grammar: ReferenceGrammar, info: KeysIndex.KeyInfo, environment: String) =
        LookupElementBuilder.create(grammar.formatSegment(info.key))
            .withLookupString(info.key)
            .withPresentableText(info.key)
            .withIcon(SecretsIcons.PROVIDER)
            .withTailText("  ${info.path}" + (info.comment.lines().firstOrNull()?.takeIf { it.isNotBlank() }?.let { "  $it" } ?: ""), true)
            .withTypeText(SecretsBundle.message("completion.type", environment), true)

    /**
     * The folders the index knows (the bound environment's, and the root of every other indexed environment) as full paths of
     * [project] when references may also name the bound project that way (Vault with an environment layout:
     * `secret/myapp/{env}`'s `/db` in `dev` is `/myapp/dev/db` of mount `secret`), else none.
     */
    private fun fullPaths(snapshot: KeysIndex.Snapshot, project: String): Set<String> {
        val grammar = SecretReference.grammarFor(snapshot.scheme)
        val scopes = (snapshot.folders.keys + "/").map { SecretScope(snapshot.projectId, snapshot.boundEnvironment, it) } +
            snapshot.environments.keys.filter { it != snapshot.boundEnvironment }.map { SecretScope(snapshot.projectId, it, "/") }
        return scopes.mapNotNullTo(LinkedHashSet()) { scope ->
            val full = runCatching { grammar.build(snapshot.scheme, scope, null, null) }.getOrNull() ?: return@mapNotNullTo null
            full.path?.takeIf { full.projectId == project && full.projectId != snapshot.projectId && full.connectionId == null }?.let(SecretScope::normalizePath)
        }
    }

    /** A key with its folder (and environment) shown; [insertFolder] inserts `folder/KEY` instead of the key alone. */
    private fun keyElement(
        key: String,
        comment: String,
        folder: String,
        snapshot: KeysIndex.Snapshot,
        environment: String? = null,
        italic: Boolean = false,
        insertFolder: Boolean = false,
    ) = LookupElementBuilder.create(if (insertFolder) folder.trimStart('/') + "/" + key else key)
        .withLookupString(key)
        .withPresentableText(key)
        .withIcon(SecretsIcons.PROVIDER)
        .withTailText("  $folder" + (comment.lines().firstOrNull()?.takeIf { it.isNotBlank() }?.let { "  $it" } ?: ""), true)
        .withTypeText(SecretsBundle.message("completion.type", environment ?: snapshot.boundEnvironment), true)
        .withItemTextItalic(italic)

    /**
     * `scheme://` of each provider whose values can be read: the bound one first and in bold, then the ones with a connection,
     * then the rest. Accepting one opens the key completion right away.
     */
    private fun schemeElements(project: Project): List<LookupElement> {
        val bound = runCatching { SecretBindingService.getInstance(project).boundProvider() }.getOrNull()
        val app = SecretsAppSettings.getInstance()
        return SecretProvider.all().filter { it.readsValues }.map { provider ->
            val connected = app.connectionsOf(provider.id).isNotEmpty()
            val isBound = provider.id == bound?.id
            val type = when {
                isBound -> SecretsBundle.message("completion.scheme.bound", provider.displayName)
                connected -> provider.displayName
                else -> SecretsBundle.message("completion.scheme.not.connected", provider.displayName)
            }
            val element = LookupElementBuilder.create("${provider.referenceScheme}://")
                .withLookupString(provider.referenceScheme)
                .withIcon(provider.icon)
                .withBoldness(isBound)
                .let { if (connected) it else it.withItemTextForeground(JBColor.GRAY) }
                .withTypeText(type, true)
                .withInsertHandler(OPEN_KEYS)
            PrioritizedLookupElement.withPriority(element, if (isBound) 3.0 else if (connected) 2.0 else 1.0)
        }
    }

    companion object {
        /**
         * Writes a binding comment as `# scheme://` (a space after a `#` typed right before it), then opens the key completion
         * when the index has keys of that provider (otherwise there would be nothing but the file's words in it).
         */
        private val OPEN_KEYS = InsertHandler<LookupElement> { context, item ->
            val document = context.document
            if (context.startOffset > 0 && document.charsSequence[context.startOffset - 1] == '#') {
                document.insertString(context.startOffset, " ")
                context.editor.caretModel.moveToOffset(context.tailOffset)
            }
            val scheme = item.lookupString.removeSuffix("://")
            val snapshot = EditorReferences.snapshot(context.file)
            if (snapshot != null && scheme.equals(snapshot.scheme, ignoreCase = true) && snapshot.boundKeys.isNotEmpty()) {
                AutoPopupController.getInstance(context.project).scheduleAutoPopup(context.editor)
            }
        }

        fun linePrefix(editor: Editor, offset: Int): String {
            val document = editor.document
            val lineStart = document.getLineStartOffset(document.getLineNumber(offset.coerceAtMost(document.textLength)))
            return document.charsSequence.subSequence(lineStart, offset.coerceAtMost(document.textLength)).toString()
        }
    }
}

/**
 * Opens the completion popup right after `process.env.`, `getenv("`, `${`, `infisical://`, `op://Dev/`, `vault://./db#` and the like,
 * and for the schemes after the `#` of a `.env` binding comment.
 */
class SecretKeyAutoPopup : TypedHandlerDelegate() {
    override fun checkAutoPopup(charTyped: Char, project: Project, editor: Editor, file: PsiFile): Result {
        if ((charTyped in SCHEME_TRIGGERS || charTyped.isLetter()) && DotEnvLines.isDotEnv(file.name) &&
            opensSchemes(SecretKeyCompletionContributor.linePrefix(editor, editor.caretModel.offset) + charTyped) &&
            SecretsAppSettings.getInstance().connections.isNotEmpty()
        ) {
            AutoPopupController.getInstance(project).scheduleAutoPopup(editor)
            return Result.CONTINUE
        }
        if (charTyped !in TRIGGERS) return Result.CONTINUE
        val prefix = SecretKeyCompletionContributor.linePrefix(editor, editor.caretModel.offset) + charTyped
        // Inside op:// or vault:// references: after a `/` or `#` that starts a name
        EnvReferences.referenceCompletion(prefix, EditorReferences.schemes())?.let { (scheme, context) ->
            val snapshot = KeysIndex.getInstance(project).current()
            if (context.prefix.isEmpty() && snapshot != null && scheme.equals(snapshot.scheme, ignoreCase = true)) {
                AutoPopupController.getInstance(project).scheduleAutoPopup(editor)
            }
            return Result.CONTINUE
        }
        if (EnvReferences.completionPrefix(prefix, EditorReferences.schemes()) == "" &&
            EditorReferences.snapshot(file)?.boundKeys?.isNotEmpty() == true
        ) {
            AutoPopupController.getInstance(project).scheduleAutoPopup(editor)
        }
        return Result.CONTINUE
    }

    companion object {
        /**
         * Whether a `.env` line typed up to [linePrefix] has just reached a binding comment's scheme: `KEY= #`, `KEY= # `,
         * `KEY= # i` (once; a longer word has its popup open already, or is a plain comment).
         */
        fun opensSchemes(linePrefix: String): Boolean =
            EnvReferences.schemeCompletion(linePrefix)?.let { (place, typed) -> place == EnvReferences.SchemePlace.COMMENT && typed.length <= 1 } == true

        private val TRIGGERS = setOf('.', '"', '\'', '{', '/', '[', '#')
        private val SCHEME_TRIGGERS = setOf('#', ' ')
    }
}
