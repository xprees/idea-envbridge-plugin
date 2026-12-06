package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.json.psi.JsonArray
import com.intellij.json.psi.JsonFile
import com.intellij.json.psi.JsonObject
import com.intellij.json.psi.JsonStringLiteral
import com.intellij.json.psi.JsonValue
import com.intellij.psi.ElementManipulators
import com.intellij.psi.PsiFile
import org.toml.lang.psi.TomlArray
import org.toml.lang.psi.TomlArrayTable
import org.toml.lang.psi.TomlFile
import org.toml.lang.psi.TomlInlineTable
import org.toml.lang.psi.TomlKey
import org.toml.lang.psi.TomlKeyValue
import org.toml.lang.psi.TomlLiteral
import org.toml.lang.psi.TomlTable
import org.toml.lang.psi.TomlValue

/** `wrangler.json` / `wrangler.jsonc` (both are the IDE's JSON language, comments included). Registered in `secrets-json.xml`. */
class JsonWranglerParser : WranglerParser {
    override fun parse(file: PsiFile): WNode.Obj? = ((file as? JsonFile)?.topLevelValue as? JsonObject)?.let(::obj)

    private fun obj(json: JsonObject): WNode.Obj = WNode.Obj().apply {
        json.propertyList.forEach { property -> entries[property.name] = node(property.value) }
    }

    private fun node(value: JsonValue?): WNode = when (value) {
        is JsonObject -> obj(value)
        is JsonArray -> WNode.Arr(value.valueList.map(::node).toMutableList())
        is JsonStringLiteral -> WNode.Str(WranglerModel.Item(value, value.value, ElementManipulators.getValueTextRange(value)))
        else -> WNode.Other
    }
}

/**
 * `wrangler.toml`: top-level keys, `[tables]` and `[[array tables]]` (dotted keys and headers included) merged into one tree as
 * TOML defines it. Registered in `secrets-toml.xml` (the TOML plugin is bundled with most IDEs, but optional).
 */
class TomlWranglerParser : WranglerParser {
    override fun parse(file: PsiFile): WNode.Obj? {
        if (file !is TomlFile) return null
        val root = WNode.Obj()
        for (child in file.children) {
            when (child) {
                is TomlKeyValue -> put(root, child)
                is TomlTable -> {
                    val table = table(root, segments(child.header.key) ?: continue)
                    child.entries.forEach { put(table, it) }
                }
                is TomlArrayTable -> {
                    val path = segments(child.header.key) ?: continue
                    val parent = table(root, path.dropLast(1))
                    val array = parent.entries[path.last()] as? WNode.Arr ?: WNode.Arr().also { parent.entries[path.last()] = it }
                    val table = WNode.Obj().also { array.items += it }
                    child.entries.forEach { put(table, it) }
                }
            }
        }
        return root
    }

    private fun segments(key: TomlKey?): List<String>? = key?.segments?.map { it.name ?: return null }?.takeIf { it.isNotEmpty() }

    /** The table at [path] below [from], created where missing (`[a.b]` after `[[a]]` is in the last `a`). */
    private fun table(from: WNode.Obj, path: List<String>): WNode.Obj {
        var current = from
        for (segment in path) {
            current = when (val existing = current.entries[segment]) {
                is WNode.Obj -> existing
                is WNode.Arr -> existing.items.lastOrNull() as? WNode.Obj ?: WNode.Obj().also { existing.items += it }
                else -> WNode.Obj().also { current.entries[segment] = it }
            }
        }
        return current
    }

    private fun put(into: WNode.Obj, keyValue: TomlKeyValue) {
        val path = segments(keyValue.key) ?: return
        table(into, path.dropLast(1)).entries[path.last()] = node(keyValue.value)
    }

    private fun node(value: TomlValue?): WNode = when (value) {
        is TomlInlineTable -> WNode.Obj().also { table -> value.entries.forEach { put(table, it) } }
        is TomlArray -> WNode.Arr(value.elements.map(::node).toMutableList())
        is TomlLiteral -> {
            val text = value.text
            if (text.startsWith('"') || text.startsWith('\'')) {
                val range = ElementManipulators.getValueTextRange(value)
                WNode.Str(WranglerModel.Item(value, range.substring(text), range))
            } else {
                WNode.Other
            }
        }
        else -> WNode.Other
    }
}
