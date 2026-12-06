package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.reference.ReferenceSyntax
import cz.xprees.secrets.core.reference.SecretReference
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * References to Bitwarden (and Vaultwarden) vault items:
 *
 * ```
 * bw://<item>/<field>                          field of an item that is in no folder (or any item, by its ID)
 * bw://<folder>/<item>/<field>                 field of an item in a personal folder
 * bw://<collection>/<item>/<field>             field of an organization item in a collection
 * bw://<a>/<b>/<item>/<field>                  nested folder or collection "a/b"
 * bw://<folder>/<item>/(star)                  every field of the item (scope import)
 * bw://<folder>/(star)(star)                   every field of every item in the folder and its subfolders
 * bw://(star)(star)                            every field of every item of the vault
 * bw://Work/Database/password?connection=<name>
 * ```
 *
 * The last segment is the field, the one before it the item, and the segments before that the folder or collection, whose
 * full name may contain `/` (Bitwarden's nesting). Folders, collections and items are names or IDs; a name that matches
 * several fails, listing the candidates by name and ID. Names may contain spaces, written as they are; other special
 * characters may be percent-encoded (a name with a `/` inside one segment is named by its ID). (star) stands for `*`.
 *
 * Fields: `username`, `password`, `totp` (the current one-time code, computed from the stored seed), `uri` (the first URI) and
 * `notes`, then custom fields by name (text, hidden and boolean; linked fields have no value of their own). The login-only
 * names are an item's built-in values for login items; on other items they name custom fields.
 *
 * Mapping: the whole vault is one project ([BitwardenProvider.PROJECT]) with one environment; `/<container…>/<item>` is the
 * folder path and the field the key. Every reference names its place, so the project is always [BitwardenProvider.PROJECT].
 */
object BitwardenGrammar : ReferenceGrammar {
    private val PARAMETERS = setOf("connection")

    override fun parse(scheme: String, body: String, original: String): SecretReference {
        val (pathPart, queryPart) = body.split('?', limit = 2).let { it[0] to it.getOrNull(1) }
        val query = ReferenceSyntax.parseQuery(queryPart)
        val unknown = query.keys - PARAMETERS
        require(unknown.isEmpty()) { "Unknown parameter(s) ${unknown.joinToString()} in '$original' (only ?connection= is supported)" }
        val connection = query["connection"]?.ifBlank { null }

        val raw = pathPart.split('/')
        require(raw.none { it.isEmpty() }) { "Reference '$original' has an empty segment; write bw://[folder/]item/field" }
        require(raw.none { it != it.trim() }) { "Reference '$original' has a segment that starts or ends with whitespace" }
        val segments = raw.map { decode(it, original) }
        require(segments.none { it.isBlank() }) { "Reference '$original' has a blank segment" }
        require(segments.none { '/' in it }) { "In '$original', a name contains an encoded '/': write nested folders as separate segments, or name the item by its ID" }
        require(raw.dropLast(1).none { it == "*" || it == "**" }) { "In '$original', * and ** may only be the last segment" }

        val last = raw.last()
        if (last == "**") {
            return SecretReference(
                scheme,
                key = null,
                path = segments.dropLast(1).takeIf { it.isNotEmpty() }?.joinToString("/", prefix = "/"),
                recursive = true,
                projectId = BitwardenProvider.PROJECT,
                connectionId = connection,
            )
        }
        require(segments.size >= 2) {
            if (last == "*") "Reference '$original' names no item: write bw://<item>/* for every field of an item, or bw://** for the whole vault"
            else "Reference '$original' needs an item and a field: bw://[folder/]item/field"
        }
        return SecretReference(
            scheme,
            key = segments.last().takeIf { last != "*" },
            path = segments.dropLast(1).joinToString("/", prefix = "/"),
            recursive = false,
            projectId = BitwardenProvider.PROJECT,
            connectionId = connection,
        )
    }

    override fun format(reference: SecretReference): String = buildString {
        append(reference.scheme).append("://")
        val path = SecretScope.normalizePath(reference.path).split('/').filter { it.isNotEmpty() }
        path.forEach { append(encode(it)).append('/') }
        append(
            when {
                reference.key != null -> encode(reference.key)
                // The root holds items, not fields: only "everything" can be named there
                reference.recursive || path.isEmpty() -> "**"
                else -> "*"
            },
        )
        append(ReferenceSyntax.formatQuery(listOfNotNull(reference.connectionId?.let { "connection" to it })))
    }

    override fun build(scheme: String, scope: SecretScope, key: String?, defaults: SecretReference.Defaults?): SecretReference {
        val root = SecretScope.normalizePath(scope.path) == "/"
        return SecretReference(
            scheme = scheme,
            key = key,
            path = scope.path.takeIf { !root },
            recursive = key == null && (root || scope.recursive),
            projectId = BitwardenProvider.PROJECT,
        )
    }

    /** A field of the bound item, or every field of it (bound to a folder: every item below it; a field can't be named at the root). */
    override fun boundReference(scheme: String, bound: SecretScope?, key: String?): SecretReference? {
        bound ?: return null
        if (key != null && SecretScope.normalizePath(bound.path) == "/") return null
        return build(scheme, bound.copy(recursive = false), key, null)
    }

    /**
     * `bw://` completes the folders, collections and unfiled items at the root; `bw://<path>/` what is below that path, and the
     * fields of the item it names (a path may be a folder or an item).
     */
    override fun completionContext(body: String): ReferenceCompletion? {
        if ('?' in body) return null
        val raw = body.split('/')
        val typed = raw.dropLast(1)
        if (typed.any { it.isEmpty() || it == "*" || it == "**" }) return null
        val names = typed.map { segment -> runCatching { decode(segment, body) }.getOrNull() ?: return null }
        val prefix = raw.last()
        val parent = names.joinToString("/", prefix = "/")
        return ReferenceCompletion.Folder(prefix, BitwardenProvider.PROJECT, parent, alsoKeys = names.isNotEmpty())
    }

    override val allowsSpaces: Boolean get() = true

    override fun formatSegment(name: String): String = encode(name)

    private fun allowedRaw(c: Char) = c.isLetterOrDigit() || c in "-_. @()+,"

    /** [segment] as written in a reference: raw where it is safe, else percent-encoded (by code point). */
    fun encode(segment: String): String {
        if (segment == "*" || segment == "**") return segment.replace("*", "%2A")
        if (segment.all(::allowedRaw) && segment == segment.trim()) return segment
        val encoded = buildString {
            segment.codePoints().forEach { cp ->
                val text = String(Character.toChars(cp))
                if (text.length == 1 && allowedRaw(text[0])) append(text[0])
                else text.toByteArray(StandardCharsets.UTF_8).forEach { append('%').append("%02X".format(it.toInt() and 0xFF)) }
            }
        }
        val lead = encoded.takeWhile { it == ' ' }.length
        val trail = encoded.takeLastWhile { it == ' ' }.length
        return if (lead == 0 && trail == 0) encoded
        else "%20".repeat(lead) + encoded.substring(lead, encoded.length - trail) + "%20".repeat(trail)
    }

    private fun decode(segment: String, original: String): String =
        if ('%' !in segment) segment
        else try {
            URLDecoder.decode(segment.replace("+", "%2B"), StandardCharsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Reference '$original' has a malformed %-escape in '$segment'", e)
        }
}
