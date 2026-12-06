package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.openapi.extensions.ExtensionPointName
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiFile
import com.intellij.psi.util.CachedValueProvider
import com.intellij.psi.util.CachedValuesManager
import com.intellij.psi.util.PsiTreeUtil

/**
 * What EnvBridge reads from a Wrangler configuration file (`wrangler.toml`, `wrangler.json`, `wrangler.jsonc`): the Worker's name
 * (and those of its `[env.<name>]` environments), `secrets_store_secrets` bindings and `secrets.required` names, each string with
 * its PSI element so the editor features can point at it. Built from a language-neutral tree ([WNode]) that a [WranglerParser]
 * makes from the TOML or JSON PSI; the TOML and JSON plugins are optional, so each parser is registered in its own config file.
 *
 * Everything here is untrusted project content: it only ever selects among names listed from the user's own Cloudflare
 * connections (see [CloudflareIndex]), never goes into a request.
 */
class WranglerModel(val workers: List<Worker>, val bindings: List<StoreBinding>) {
    /** A string value: its element (the string literal) and the range of the value inside it (without quotes). */
    class Item(val element: PsiElement, val value: String, val valueRange: TextRange)

    /**
     * The Worker of the top level ([env] null) or of one environment: its script name (an environment without its own `name` is
     * `<name>-<env>`, as Wrangler names it), the `name` string where there is one, the required secret names, and the account.
     * [declaresSecrets]: it has a `secrets` object of its own (not inherited by environments), with which `wrangler dev` reads
     * the required names from the process environment too.
     */
    class Worker(
        val env: String?,
        val script: String?,
        val nameItem: Item?,
        val required: List<Item>,
        val accountId: String?,
        val declaresSecrets: Boolean = required.isNotEmpty(),
    )

    /** One `{ binding, store_id, secret_name }` of `secrets_store_secrets`. */
    class StoreBinding(val env: String?, val binding: Item?, val storeId: Item?, val secretName: Item?, val accountId: String?)

    sealed interface Hit {
        val item: Item
    }

    class StoreIdHit(val binding: StoreBinding, override val item: Item) : Hit
    class SecretNameHit(val binding: StoreBinding, override val item: Item) : Hit
    class RequiredHit(val worker: Worker, override val item: Item) : Hit
    class WorkerNameHit(val worker: Worker, override val item: Item) : Hit

    private val hits: List<Hit> by lazy {
        bindings.flatMap { b -> listOfNotNull(b.storeId?.let { StoreIdHit(b, it) }, b.secretName?.let { SecretNameHit(b, it) }) } +
            workers.flatMap { w -> w.required.map { RequiredHit(w, it) } + listOfNotNull(w.nameItem?.let { WorkerNameHit(w, it) }) }
    }

    /** The string [element] is (or is inside), when it is one EnvBridge understands. */
    fun hitAt(element: PsiElement): Hit? = hits.firstOrNull { PsiTreeUtil.isAncestor(it.item.element, element, false) }

    /** The Worker of [env] (the top level for null, or for an environment the file doesn't define). */
    fun worker(env: String?): Worker? = workers.firstOrNull { it.env == env } ?: workers.firstOrNull { it.env == null }

    /** The Wrangler environments the file defines (null: the top level, always first). */
    val environments: List<String?> get() = workers.map { it.env }

    companion object {
        val FILE_NAMES = setOf("wrangler.toml", "wrangler.json", "wrangler.jsonc")

        fun isWranglerFile(name: String) = name in FILE_NAMES

        /** The model of [file] (cached until the file changes), or null when it is no Wrangler file or no parser reads it. */
        fun of(file: PsiFile): WranglerModel? {
            val original = file.originalFile
            if (!isWranglerFile(original.name)) return null
            // A completion copy changes with every key typed: not worth caching
            if (original != file) return build(file)
            return CachedValuesManager.getCachedValue(file) { CachedValueProvider.Result.create(build(file), file) }
        }

        private fun build(file: PsiFile): WranglerModel? {
            val root = WranglerParser.EP.extensionList.firstNotNullOfOrNull { runCatching { it.parse(file) }.getOrNull() } ?: return null
            return interpret(root)
        }

        /** Reads the model out of the root object of a Wrangler file. */
        fun interpret(root: WNode.Obj): WranglerModel {
            val topAccount = root.string("account_id")?.value
            val topName = root.string("name")
            val workers = mutableListOf<Worker>()
            val bindings = mutableListOf<StoreBinding>()
            workers += Worker(null, topName?.value?.takeIf { it.isNotBlank() }, topName, required(root), topAccount, root.entries["secrets"] is WNode.Obj)
            bindings += storeBindings(root, null, topAccount)
            (root.entries["env"] as? WNode.Obj)?.entries?.forEach { (env, node) ->
                val obj = node as? WNode.Obj ?: return@forEach
                val account = obj.string("account_id")?.value ?: topAccount
                val name = obj.string("name")
                val script = name?.value?.takeIf { it.isNotBlank() } ?: topName?.value?.takeIf { it.isNotBlank() }?.let { "$it-$env" }
                workers += Worker(env, script, name, required(obj), account, obj.entries["secrets"] is WNode.Obj)
                bindings += storeBindings(obj, env, account)
            }
            return WranglerModel(workers, bindings)
        }

        private fun required(obj: WNode.Obj): List<Item> =
            ((obj.entries["secrets"] as? WNode.Obj)?.entries?.get("required") as? WNode.Arr)?.items.orEmpty().mapNotNull { (it as? WNode.Str)?.item }

        private fun storeBindings(obj: WNode.Obj, env: String?, account: String?): List<StoreBinding> =
            (obj.entries["secrets_store_secrets"] as? WNode.Arr)?.items.orEmpty().mapNotNull { node ->
                val binding = node as? WNode.Obj ?: return@mapNotNull null
                StoreBinding(env, binding.string("binding"), binding.string("store_id"), binding.string("secret_name"), account)
            }
    }
}

/** A Wrangler file as plain data: objects, arrays and strings (with their elements); anything else is [Other]. */
sealed interface WNode {
    class Obj(val entries: LinkedHashMap<String, WNode> = LinkedHashMap()) : WNode {
        fun string(key: String): WranglerModel.Item? = (entries[key] as? Str)?.item
    }

    class Arr(val items: MutableList<WNode> = mutableListOf()) : WNode

    class Str(val item: WranglerModel.Item) : WNode

    data object Other : WNode
}

/** Turns one language's PSI of a Wrangler file into a [WNode.Obj] (TOML, JSON). Registered by the optional language configs. */
interface WranglerParser {
    /** The root object of [file], or null when [file] isn't in this parser's language. */
    fun parse(file: PsiFile): WNode.Obj?

    companion object {
        val EP = ExtensionPointName<WranglerParser>("cz.xprees.secrets.wranglerParser")
    }
}
