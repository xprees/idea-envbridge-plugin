package cz.xprees.secrets.editor

import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.editor.Document
import com.intellij.openapi.project.Project
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretOrigin
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.WriteOutcome
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.DotEnvComparison
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.SecretsService
import org.jetbrains.annotations.VisibleForTesting

/**
 * *Move File to Secret Manager…*: every plaintext value of a `.env` file goes to one folder of one environment of the bound
 * project, and each line whose write succeeded gets a reference instead of its value (the format *Extract Value to Secret
 * Manager…* writes, see [bindToReference]). The preview (`MoveDotEnvDialog`) shows what happens to each key ([plan]); the
 * writes ([write]) run off the EDT, the file edit ([applyReferences]) is one undoable command.
 */
object DotEnvMove {
    /** A plaintext line of the file: its key and the value a launch would load. */
    data class Candidate(val key: String, val value: String)

    enum class Action {
        /** No secret with this key in the folder. */
        CREATE,

        /** A secret with a different (or unreadable) value: replaced only when ticked. */
        OVERWRITE,

        /** The secret already has this value: nothing to write, the line only gets its reference. */
        SAME,
    }

    data class Item(val key: String, val value: String, val action: Action, val selected: Boolean)

    /** What happened to the [Item]s that were moved. */
    data class Report(
        /** Keys written (or already equal) whose lines now hold a reference. */
        val moved: List<String> = emptyList(),
        /** Keys whose write waits for an approval (a change request): their lines are left as they are. */
        val pending: List<String> = emptyList(),
        /** Keys whose write failed, with the reason. Their lines are left as they are. */
        val failed: Map<String, String> = emptyMap(),
        /** Nothing was written: read-only, a provider that can't write, or a declined production confirmation. */
        val refused: String? = null,
    )

    /** Whether [fileName] is a `.env` file that can be moved (templates such as `.env.example` hold no real values). */
    fun canMove(fileName: String): Boolean = DotEnvLines.isDotEnv(fileName) && !DotEnvComparison.isTemplate(fileName)

    /**
     * The plaintext lines of [text] (see [isPlaintext]; lines with a binding comment are not), one per key (the last one, as a
     * launch reads it), with the value as a launch loads it (quotes and escapes resolved).
     */
    fun candidates(project: Project, text: String): List<Candidate> {
        val loaded = DotEnv.parse(text)
        return DotEnvLines.parse(text).associateBy { it.name }.values
            .filter { it.binding == null && isPlaintext(project, it) }
            .map { Candidate(it.name, loaded[it.name]?.takeIf(String::isNotEmpty) ?: it.value) }
    }

    /**
     * What happens to each of [candidates] given the secrets that exist in the target folder ([existing]: key → value, null
     * when the value can't be read). New keys are created, equal ones are skipped (reference only), and different ones are
     * only offered for overwriting: unticked until the user ticks them.
     */
    fun plan(candidates: List<Candidate>, existing: Map<String, String?>): List<Item> = candidates.map { candidate ->
        val action = when {
            candidate.key !in existing -> Action.CREATE
            existing[candidate.key] == candidate.value -> Action.SAME
            else -> Action.OVERWRITE
        }
        Item(candidate.key, candidate.value, action, selected = action != Action.OVERWRITE)
    }

    /** The secrets of the folder [scope] itself (not its subfolders or imports): key → value, null when hidden. Off the EDT. */
    fun existing(connection: SecretConnection, scope: SecretScope): Map<String, String?> {
        val folder = SecretScope.normalizePath(scope.path)
        return SecretsService.getInstance().secrets(connection, scope.copy(path = folder, recursive = false), fresh = true)
            .filter { it.origin != SecretOrigin.IMPORTED && SecretScope.normalizePath(it.path) == folder }
            .associate { entry: SecretEntry -> entry.key to entry.value.reveal().takeUnless { entry.valueHidden } }
    }

    /**
     * Why nothing may be written to [connection] (read-only setting, a provider that can't write), or null. The writes refuse
     * as well; this is for saying so before trying.
     */
    fun refusal(connection: SecretConnection): String? = when {
        !SecretsService.getInstance().writesAllowed -> SecretsBundle.message("dotenv.move.read.only")
        !SecretsService.getInstance().writesAllowed(connection) ->
            SecretsBundle.message("dotenv.move.no.writes", SecretProvider.byId(connection.providerId)?.displayName ?: connection.providerId)
        else -> null
    }

    /**
     * Writes the selected [items] to [scope], one by one, so one refusal doesn't stop the rest: creates new keys, overwrites
     * the others; equal ones need no write. Key → outcome (null: nothing written), or the failure. Off the EDT.
     */
    fun write(connection: SecretConnection, scope: SecretScope, items: List<Item>): Map<String, Result<WriteOutcome?>> {
        val service = SecretsService.getInstance()
        return items.filter { it.selected }.associate { item ->
            item.key to runCatching {
                when (item.action) {
                    Action.SAME -> null
                    Action.CREATE -> service.createSecret(connection, scope, item.key, SecretValue(item.value))
                    Action.OVERWRITE -> service.updateSecret(connection, scope, item.key, SecretValue(item.value))
                }
            }
        }
    }

    /**
     * Replaces the values of the keys whose write succeeded ([outcomes]) with references to where they are now, in one
     * undoable command, and reports what happened to each key. On the EDT.
     */
    fun applyReferences(project: Project, document: Document, connection: SecretConnection, scope: SecretScope, outcomes: Map<String, Result<WriteOutcome?>>): Report {
        val snapshot = KeysIndex.getInstance(project).current()
        val provider = SecretProvider.byId(connection.providerId)
        val moved = outcomes.filterValues { it.getOrNull() == WriteOutcome.APPLIED || (it.isSuccess && it.getOrNull() == null) }.keys.toList()
        val references = moved.associateWith { key ->
            // Where the secret ended up (a 1Password secret created at a vault's root is a new item), as Extract does
            val (path, createdKey) = provider?.createdSecretLocation(scope, key) ?: (scope.path to key)
            snapshot?.reference(createdKey, path, scope.environment)
        }.filterValues { it != null }.mapValues { it.value!! }
        if (references.isNotEmpty()) {
            WriteCommandAction.runWriteCommandAction(project, SecretsBundle.message("dotenv.move.command"), null, {
                references.forEach { (key, reference) -> bindToReference(document, key, reference, keepValue = false) }
            })
        }
        KeysIndex.getInstance(project).refreshAsync()
        return Report(
            moved = references.keys.toList(),
            pending = outcomes.filterValues { it.getOrNull() == WriteOutcome.APPROVAL_REQUESTED }.keys.toList(),
            failed = outcomes.mapNotNull { (key, result) ->
                result.exceptionOrNull()?.let { key to ((it as? SecretProviderException)?.message ?: it.message ?: it.javaClass.simpleName) }
            }.toMap() + (moved - references.keys).associateWith { SecretsBundle.message("dotenv.move.no.reference") },
        )
    }

    /**
     * The whole move without the dialog: refuses when writes aren't allowed or a production environment isn't confirmed
     * ([confirmProduction] is asked with the environment), then [write]s and [applyReferences]. Blocking (the writes); the
     * dialog runs the same steps with a progress indicator.
     */
    fun move(
        project: Project,
        document: Document,
        connection: SecretConnection,
        scope: SecretScope,
        items: List<Item>,
        confirmProduction: (String) -> Boolean,
    ): Report {
        refusal(connection)?.let { return Report(refused = it) }
        if (ProdGuard.needsConfirmation(project, scope.environment) && !confirmProduction(scope.environment)) {
            return Report(refused = SecretsBundle.message("dotenv.move.cancelled"))
        }
        return applyReferences(project, document, connection, scope, write(connection, scope, items))
    }

    /**
     * The environment a `.env` file is for, from its name (`.env.production` → `prod` when the project has `prod`, and
     * `production.env` likewise), or null (`.env`, `.env.local`). Exact names win; the built-in aliases are dev↔development,
     * prod↔production, stage↔staging, test↔testing.
     */
    @VisibleForTesting
    internal fun environmentForFile(fileName: String, environments: List<String>): String? {
        val aliases = listOf("dev" to "development", "prod" to "production", "stage" to "staging", "test" to "testing")
        val words = fileName.lowercase().split('.').filter { it.isNotEmpty() && it != "env" && it != "local" }
        for (word in words) {
            val names = listOf(word) + aliases.mapNotNull { (a, b) -> if (a == word) b else if (b == word) a else null }
            for (name in names) environments.firstOrNull { it.equals(name, ignoreCase = true) }?.let { return it }
        }
        return null
    }
}
