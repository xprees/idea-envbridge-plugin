package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretFolder
import cz.xprees.secrets.core.model.SecretMetadata
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind

/**
 * A decrypted [BwVault] as EnvBridge's folders and keys (see [BitwardenGrammar] for the reference form). Pure: no I/O, so the
 * native client and the CLI map a vault the same way.
 *
 * - **Containers** are personal folders and organization collections, in one namespace. A container is listed (and found) by
 *   its full name, which may contain `/` (Bitwarden's nesting: "Work/Prod" is listed as `Prod` below a folder `Work`, which
 *   needn't exist itself), or by its ID when its name is shared with another container or can't be a path.
 * - **Items** are folders holding keys: an item in no folder and no collection is at the root, a personal item is in its
 *   folder, an organization item in each of its collections (and in the user's folder, if they filed it in one). An item is
 *   listed by its name, or by its ID when another item there has the same name (ignoring case), when the name is also a
 *   container's, or can't be a path segment. Any item can also be named by its ID at the root (`bw://<id>/field`).
 * - **Keys** are an item's values ([entries]): the built-in ones, then its custom fields.
 *
 * Names are matched exactly, else ignoring case when that matches one; several matches fail with
 * [Kind.CONFIGURATION], naming each candidate by name and ID (never a value).
 */
class BitwardenTree(val vault: BwVault) {
    /** A folder or collection. */
    class Container(val id: String, val name: String, val organizationId: String?) {
        val isCollection: Boolean get() = organizationId != null
    }

    val containers: List<Container> =
        vault.folders.map { Container(it.id, it.name, null) } + vault.collections.map { Container(it.id, it.name, it.organizationId) }

    private val organizationNames = vault.organizations.associate { it.id to it.name }

    /** Each container's listed path: `/<full name>`, or `/<id>`. */
    private val listedPaths: Map<String, String> = run {
        val counts = containers.groupingBy { it.name.lowercase() }.eachCount()
        containers.associate { c -> c.id to "/" + if (usableContainerName(c.name) && counts[c.name.lowercase()] == 1) c.name else c.id }
    }

    fun listedPath(container: Container): String = listedPaths.getValue(container.id)

    /** The items directly in [container] (null: the root). */
    fun itemsIn(container: Container?): List<BwCipher> = when {
        container == null -> vault.ciphers.filter { it.folderId == null && it.collectionIds.isEmpty() }
        container.isCollection -> vault.ciphers.filter { container.id in it.collectionIds }
        else -> vault.ciphers.filter { it.folderId == container.id }
    }

    /** The next path segments below [path] that lead to containers (listed by name), with the container there if there is one. */
    private fun subContainerSegments(path: String): Set<String> {
        val below = if (path == "/") "/" else "$path/"
        return listedPaths.values.filter { it.startsWith(below) && it.length > below.length }
            .map { it.substring(below.length).substringBefore('/') }.toCollection(LinkedHashSet())
    }

    /** Each item of [items] (all in one place, below [path]) with its segment there. */
    private fun itemSegments(items: List<BwCipher>, path: String): List<Pair<BwCipher, String>> {
        val reserved = subContainerSegments(path).mapTo(HashSet()) { it.lowercase() }
        val counts = items.groupingBy { it.name.lowercase() }.eachCount()
        return items.map { item ->
            item to if (usableSegment(item.name) && counts[item.name.lowercase()] == 1 && item.name.lowercase() !in reserved) item.name else item.id
        }
    }

    // ---- Finding -------------------------------------------------------------------------------------------------------

    /** The container [path] names (full name, or a single segment that is a container's ID), or null. */
    fun container(path: String): Container? {
        val segments = segments(path)
        if (segments.isEmpty()) return null
        if (segments.size == 1) containers.firstOrNull { it.id == segments[0] }?.let { return it }
        val name = segments.joinToString("/")
        // A container's listed path (its ID when its name is ambiguous) names it too
        containers.firstOrNull { listedPaths[it.id] == "/$name" }?.let { return it }
        return pick(containers, name, { it.name }, ::describeContainer, "folders or collections")
    }

    /** Whether [path] is a container, or leads to containers (a part of a nested name), so it holds items rather than keys. */
    fun isContainerPath(path: String): Boolean {
        val normalized = SecretScope.normalizePath(path)
        if (normalized == "/") return true
        if (subContainerSegments(normalized).isNotEmpty()) return true
        return runCatching { container(normalized) }.getOrNull() != null
    }

    /** The item [path] names (`/[container…/]item`), or null. Throws CONFIGURATION when a name matches several. */
    fun item(path: String): BwCipher? {
        val segments = segments(path)
        if (segments.isEmpty()) return null
        val wanted = segments.last()
        if (segments.size == 1) {
            vault.ciphers.firstOrNull { it.id == wanted }?.let { return it }
            return pick(itemsIn(null), wanted, { it.name }, { describe(it) }, "items")
        }
        val container = container(segments.dropLast(1).joinToString("/", prefix = "/")) ?: return null
        val items = itemsIn(container)
        items.firstOrNull { it.id == wanted }?.let { return it }
        return pick(items, wanted, { it.name }, { describe(it) }, "items in ${listedPath(container)}")
    }

    /**
     * The items `bw get item <query>` finds, as varlock's `bwp()` reads them (bw's `GetCommand.getCipherView`): a GUID names
     * the item with that ID (none: no item). Otherwise bw's basic search (`SearchService.searchCiphersBasic`): the query, trimmed and
     * lowercased, is split at whitespace, and every term must occur (ignoring case and accents) in the item's name, its username,
     * the host name of one of its URIs or its notes, or be at least 8 characters that start its ID. The whole vault is searched,
     * every folder and collection. Unlike bw, a card's or identity's subtitle (brand and number, the person's name) and an SSH
     * key's fingerprint are not searched (EnvBridge doesn't decrypt them), and archived items are not left out.
     */
    fun search(query: String): List<BwCipher> {
        val trimmed = query.trim()
        if (GUID.matches(trimmed)) return vault.ciphers.filter { it.id.equals(trimmed, ignoreCase = true) }
        val terms = normalizeSearch(trimmed.lowercase()).split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (terms.isEmpty()) return emptyList()
        return vault.ciphers.filter { item ->
            val name = item.name.lowercase().let(::normalizeSearch)
            val username = item.login?.username?.lowercase()?.let(::normalizeSearch)
            val hosts = item.login?.uris.orEmpty().mapNotNull(::hostname).map { normalizeSearch(it.lowercase()) }
            val notes = item.notes?.lowercase()?.let(::normalizeSearch)
            terms.all { term ->
                term in name || term.length >= 8 && item.id.lowercase().startsWith(term) ||
                    username != null && term in username || hosts.any { term in it } || notes != null && term in notes
            }
        }
    }

    /**
     * The value varlock's `bwp(query, field=…)` resolves to ([search], then the plugin's `extractBwItemField`): `password`,
     * `username`, `notes`, `totp` (the stored seed or `otpauth://` URI, not a code) and `uri` (the first) are the login's
     * built-in values (exactly these names); any other [field] is the first custom field of that name, ignoring case (a field
     * without a value, such as a linked one, is ""). No item: null.
     *
     * @throws SecretProviderException CONFIGURATION when several items match (naming each by name and ID) or the item has no
     *   such value (naming its custom fields, never a value); FORBIDDEN when an organization hides the value from this user
     */
    fun varlockField(query: String, field: String): String? {
        val matches = search(query)
        if (matches.size > 1) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "\"${query.trim()}\" finds several items in the Bitwarden vault (bw's search matches names, usernames, URIs and notes): " +
                    "${matches.joinToString { describe(it) }}; name the one you mean by its ID",
            )
        }
        val item = matches.singleOrNull() ?: return null
        item.problem?.let { throw SecretProviderException(Kind.SERVER, "Item \"${item.name}\" can't be read: $it") }
        fun none(what: String): Nothing = throw SecretProviderException(Kind.CONFIGURATION, "Item \"${item.name}\" has $what")
        fun builtin(builtin: BwBuiltin, value: String?, what: String): String {
            if (value == null) none(what)
            if (hidden(item, Target.Builtin(builtin))) forbidden(item, field)
            return value
        }
        return when (field) {
            "password" -> builtin(BwBuiltin.PASSWORD, item.login?.password, "no password field")
            "username" -> builtin(BwBuiltin.USERNAME, item.login?.username, "no username field")
            "notes" -> builtin(BwBuiltin.NOTES, item.notes, "no notes")
            "totp" -> builtin(BwBuiltin.TOTP, item.login?.totp, "no TOTP field")
            "uri" -> builtin(BwBuiltin.URI, item.login?.uris?.firstOrNull(), "no URI field")
            else -> {
                val index = item.fields.indexOfFirst { it.name.equals(field, ignoreCase = true) }
                if (index < 0) {
                    val names = item.fields.map { it.name }.filter { it.isNotBlank() }
                    none("no field \"$field\" (standard fields: password, username, notes, totp, uri; custom fields: ${names.joinToString().ifEmpty { "none" }})")
                }
                val custom = item.fields[index]
                if (hidden(item, Target.Field(index, custom))) forbidden(item, field)
                custom.value.orEmpty()
            }
        }
    }

    private fun forbidden(item: BwCipher, field: String): Nothing =
        throw SecretProviderException(Kind.FORBIDDEN, "No permission to read $field of item \"${item.name}\" (its collection hides passwords)")

    /** Where [path] (a container) creates an item: its folder, or its collection (with the organization). Null for the root. */
    fun containerFor(path: String): Container? = if (SecretScope.normalizePath(path) == "/") null else container(path)

    // ---- Listing -------------------------------------------------------------------------------------------------------

    /** What is directly below [path]: containers (and parts of nested names) and items. An item holds no folders. */
    fun folders(path: String): List<SecretFolder> {
        val normalized = SecretScope.normalizePath(path)
        val container = if (normalized == "/") null else container(normalized)
        if (normalized != "/" && container == null && subContainerSegments(normalized).isEmpty()) {
            if (item(normalized) != null) return emptyList()
            throw SecretProviderException(Kind.NOT_FOUND, "No folder or collection $normalized in the Bitwarden vault")
        }
        val prefix = if (normalized == "/") "" else normalized
        val folders = subContainerSegments(normalized).map { segment ->
            val full = "$prefix/$segment"
            val exact = containers.firstOrNull { listedPaths[it.id] == full }
            val name = if (exact != null && listedPaths[exact.id] == "/${exact.id}") "${exact.name.ifBlank { "(no name)" }} (${exact.id})" else segment
            SecretFolder(name, full, exact?.let { SecretMetadata(description = containerDescription(it)) })
        }
        val items = if (normalized == "/" || container != null) {
            itemSegments(itemsIn(container), normalized).map { (item, segment) ->
                val name = if (segment == item.id && item.name != item.id) "${item.name.ifBlank { "(no name)" }} (${item.id})" else segment
                SecretFolder(name, "$prefix/$segment", SecretMetadata(description = typeName(item.type)))
            }
        } else {
            emptyList()
        }
        return folders.sortedBy { it.name.lowercase() } + items.sortedBy { it.name.lowercase() }
    }

    /**
     * The keys of [scope]: an item's values; a container (not recursive) has none; recursive, every item below it (the root:
     * the whole vault), each item once.
     */
    fun secrets(scope: SecretScope): List<SecretEntry> {
        val path = SecretScope.normalizePath(scope.path)
        if (!scope.recursive || path != "/" && !isContainerPath(path)) {
            item(path)?.let { return entries(it, path, scope.environment, aliases(it, path)) }
            if (isContainerPath(path)) return emptyList()
            throw SecretProviderException(Kind.NOT_FOUND, "No item $path in the Bitwarden vault")
        }
        val seen = HashSet<String>()
        val result = mutableListOf<SecretEntry>()
        for ((item, itemPath) in placements) {
            if (path != "/" && !itemPath.startsWith("$path/")) continue
            if (!seen.add(item.id) || item.problem != null) continue
            result += entries(item, itemPath, scope.environment, aliases(item, itemPath))
        }
        return result
    }

    /** Every place each item is listed at, as (item, path); the first place of an item is its folder, else a collection (named ones first), else the root. */
    val placements: List<Pair<BwCipher, String>> by lazy {
        val result = mutableListOf<Pair<BwCipher, String>>()
        // Folders before collections, containers listed by name before those listed by ID
        val ordered = containers.sortedWith(compareBy<Container>({ it.isCollection }, { listedPath(it) == "/${it.id}" }, { listedPath(it).lowercase() }))
        for (container in ordered) {
            val path = listedPath(container)
            itemSegments(itemsIn(container), path).forEach { (item, segment) -> result += item to "$path/$segment" }
        }
        itemSegments(itemsIn(null), "/").forEach { (item, segment) -> result += item to "/$segment" }
        // An item whose folder and collections are all unknown (not synced to this user) is still readable by its ID
        val placed = result.mapTo(HashSet()) { it.first.id }
        vault.ciphers.filter { it.id !in placed }.forEach { result += it to "/${it.id}" }
        result
    }

    private val placementsById: Map<String, List<String>> by lazy { placements.groupBy({ it.first.id }, { it.second }) }

    /** The other paths references may name [item] by (its other places and `/<id>`), each to [listed], for the keys index. */
    private fun aliases(item: BwCipher, listed: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        placementsById[item.id].orEmpty().filter { it != listed }.forEach { result[it] = listed }
        if (listed != "/${item.id}") result["/${item.id}"] = listed
        return result
    }

    private fun describeContainer(c: Container) = "\"${c.name}\" (${containerDescription(c).lowercase()}, ID ${c.id})"

    private fun containerDescription(c: Container): String =
        if (c.isCollection) "Collection of ${organizationNames[c.organizationId] ?: c.organizationId}" else "Folder"

    companion object {
        /** What a field read as a key of an item is (for writes): a built-in value or the custom field at an index. */
        sealed class Target {
            data class Builtin(val builtin: BwBuiltin) : Target()

            data class Field(val index: Int, val field: BwField) : Target()
        }

        /** The keys that name an item's built-in values ([BwBuiltin]): all of them on a login, `notes` on other items. */
        fun builtinKeys(item: BwCipher): Set<String> =
            BwBuiltin.entries.filter { !it.loginOnly || item.type == BwCipher.LOGIN }.mapTo(LinkedHashSet()) { it.key }

        /** The built-in value or custom field [key] names on [item], or null. */
        fun target(item: BwCipher, key: String): Target? {
            BwBuiltin.of(key)?.takeIf { it.key in builtinKeys(item) }?.let { return Target.Builtin(it) }
            val index = item.fields.indexOfFirst { it.name == key && it.type != BwField.LINKED }
            return if (index >= 0) Target.Field(index, item.fields[index]) else null
        }

        /** The stored value of [target] (a TOTP's seed, not its code), or null when empty. */
        fun rawValue(item: BwCipher, target: Target): String? = when (target) {
            is Target.Field -> target.field.value
            is Target.Builtin -> when (target.builtin) {
                BwBuiltin.USERNAME -> item.login?.username
                BwBuiltin.PASSWORD -> item.login?.password
                BwBuiltin.TOTP -> item.login?.totp
                BwBuiltin.URI -> item.login?.uris?.firstOrNull()
                BwBuiltin.NOTES -> item.notes
            }
        }?.takeIf { it.isNotEmpty() }

        /** Whether [target]'s value is hidden from this user (an organization's "hide passwords"). */
        fun hidden(item: BwCipher, target: Target): Boolean = !item.viewPassword && when (target) {
            is Target.Builtin -> target.builtin == BwBuiltin.PASSWORD || target.builtin == BwBuiltin.TOTP
            is Target.Field -> target.field.type == BwField.HIDDEN
        }

        /**
         * [item]'s keys, in order: `username`, `password`, `totp` (the current code), `uri` (the first) and `notes`, then custom
         * fields (linked ones, blank names, names of built-in values and repeated names left out). Empty values are left out;
         * a value the user may not see is listed without it. The item's notes are every other key's comment.
         */
        fun entries(item: BwCipher, path: String, environment: String, aliases: Map<String, String> = emptyMap(), nowMillis: Long = System.currentTimeMillis()): List<SecretEntry> {
            item.problem?.let { throw SecretProviderException(Kind.SERVER, "Item \"${item.name}\" can't be read: $it") }
            val notes = item.notes.orEmpty()
            val result = mutableListOf<SecretEntry>()
            fun add(key: String, target: Target, id: String) {
                val hidden = hidden(item, target)
                val raw = rawValue(item, target)
                if (raw == null && !hidden) return
                val value = when {
                    hidden -> ""
                    target is Target.Builtin && target.builtin == BwBuiltin.TOTP -> runCatching { BitwardenTotp.code(raw!!, nowMillis) }.getOrNull() ?: return
                    else -> raw!!
                }
                result += SecretEntry(
                    key = key,
                    value = SecretValue(value),
                    comment = if (key == BwBuiltin.NOTES.key && target is Target.Builtin) "" else notes,
                    path = path,
                    environment = environment,
                    valueHidden = hidden,
                    id = id,
                    pathAliases = aliases,
                )
            }
            val builtins = builtinKeys(item)
            for (builtin in BwBuiltin.entries) if (builtin.key in builtins) add(builtin.key, Target.Builtin(builtin), "builtin:${builtin.key}")
            val seen = HashSet(builtins)
            item.fields.forEachIndexed { index, field ->
                if (field.type == BwField.LINKED || field.name.isBlank() || !seen.add(field.name)) return@forEachIndexed
                add(field.name, Target.Field(index, field), "field:$index")
            }
            return result
        }

        fun segments(path: String): List<String> = SecretScope.normalizePath(path).split('/').filter { it.isNotEmpty() }

        /** bw's `Utils.isGuid`. */
        private val GUID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOption.IGNORE_CASE)

        /** bw's `normalizeSearchQuery`: accents removed (NFD without combining marks). */
        private fun normalizeSearch(text: String): String = java.text.Normalizer.normalize(text, java.text.Normalizer.Form.NFD).replace(Regex("[\\u0300-\\u036f]"), "")

        /** The host name of a login URI, as bw's search reads it (none for data:, about: and file: URIs); no scheme means http. */
        private fun hostname(uri: String): String? {
            val text = uri.trim()
            if (text.isEmpty() || text.startsWith("data:") || text.startsWith("about:") || text.startsWith("file:")) return null
            return runCatching { java.net.URI(if ("://" in text) text else "http://$text").host }.getOrNull()
        }

        private fun usableSegment(name: String) = name.isNotBlank() && '/' !in name && name == name.trim() && name != "*" && name != "**"

        private fun usableContainerName(name: String) = name.isNotBlank() && name.split('/').all(::usableSegment)

        fun typeName(type: Int): String = when (type) {
            1 -> "Login"
            2 -> "Secure note"
            3 -> "Card"
            4 -> "Identity"
            5 -> "SSH key"
            else -> "Item"
        }

        private fun describe(item: BwCipher) = "\"${item.name}\" (${typeName(item.type).lowercase()}, ID ${item.id})"


        /**
         * The one of [candidates] named [wanted]: exactly, else ignoring case. Several: CONFIGURATION naming each by name and ID.
         */
        private fun <T> pick(candidates: List<T>, wanted: String, name: (T) -> String, describe: (T) -> String, what: String): T? {
            val exact = candidates.filter { name(it) == wanted }
            val matches = exact.ifEmpty { candidates.filter { name(it).equals(wanted, ignoreCase = true) } }
            if (matches.size <= 1) return matches.firstOrNull()
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "\"$wanted\" matches several $what in the Bitwarden vault: ${matches.joinToString { describe(it) }}; name the one you mean by its ID",
            )
        }
    }
}
