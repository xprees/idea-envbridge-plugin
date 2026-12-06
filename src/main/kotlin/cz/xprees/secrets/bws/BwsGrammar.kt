package cz.xprees.secrets.bws

import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.reference.ReferenceSyntax
import cz.xprees.secrets.core.reference.SecretReference
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * References to Bitwarden Secrets Manager secrets:
 *
 * ```
 * bws://DB_PASSWORD                    secret DB_PASSWORD of the bound project
 * bws://Backend/DB_PASSWORD            secret DB_PASSWORD of project Backend (a name or a project ID)
 * bws://Backend/(star)                 every secret of project Backend (scope import)
 * bws://(star)                         every secret of the bound project
 * bws://Backend/DB_PASSWORD?connection=<name>
 * ```
 *
 * A Secrets Manager project is a flat list of secrets, so a reference has at most two segments: the project and the key.
 * Keys and project names may contain any character: a `/`, a leading or trailing space, `%` and other special characters are
 * percent-encoded (`bws://Backend/team%2Fdb`), as [encode] writes them. A project name that matches several projects fails,
 * naming them; their IDs always work. `**` means the same as `*`. (star) stands for `*`.
 *
 * Mapping: a project is an EnvBridge project (by ID) with one environment ([BwsProvider.ENVIRONMENT]); the folder is always `/`.
 */
object BwsGrammar : ReferenceGrammar {
    const val SCHEME = "bws"

    private val PARAMETERS = setOf("connection")

    override fun parse(scheme: String, body: String, original: String): SecretReference {
        val (pathPart, queryPart) = body.split('?', limit = 2).let { it[0] to it.getOrNull(1) }
        val query = ReferenceSyntax.parseQuery(queryPart)
        val unknown = query.keys - PARAMETERS
        require(unknown.isEmpty()) { "Unknown parameter(s) ${unknown.joinToString()} in '$original' (only ?connection= is supported)" }
        val raw = pathPart.split('/')
        require(raw.none { it.isEmpty() }) { "Reference '$original' has an empty segment; write $scheme://[project/]KEY" }
        require(raw.size <= 2) {
            "Secrets Manager has no folders: write $scheme://[project/]KEY, and a / inside a key as %2F (in '$original')"
        }
        require(raw.none { it != it.trim() }) { "Reference '$original' has a segment that starts or ends with whitespace" }
        val segments = raw.map { decode(it, original) }
        require(segments.none { it.isBlank() }) { "Reference '$original' has a blank segment" }
        require(raw.size == 1 || raw[0] != "*" && raw[0] != "**") { "In '$original', * may only be the last segment" }
        val last = raw.last()
        return SecretReference(
            scheme,
            key = segments.last().takeIf { last != "*" && last != "**" },
            projectId = segments.takeIf { it.size == 2 }?.first(),
            connectionId = query["connection"]?.ifBlank { null },
        )
    }

    override fun format(reference: SecretReference): String = buildString {
        append(reference.scheme).append("://")
        reference.projectId?.let { append(encode(it)).append('/') }
        append(reference.key?.let(::encode) ?: "*")
        append(ReferenceSyntax.formatQuery(listOfNotNull(reference.connectionId?.let { "connection" to it })))
    }

    /** The project is left out when it is the bound one ([defaults]), as references to the bound project are written. */
    override fun build(scheme: String, scope: SecretScope, key: String?, defaults: SecretReference.Defaults?): SecretReference =
        SecretReference(scheme, key = key, projectId = scope.projectId.takeIf { it != defaults?.projectId })

    override fun boundReference(scheme: String, bound: SecretScope?, key: String?): SecretReference = SecretReference(scheme, key = key)

    /** `bws://` completes projects and the bound project's keys; `bws://<project>/` that project's keys. */
    override fun completionContext(body: String): ReferenceCompletion? {
        if ('?' in body) return null
        val raw = body.split('/')
        return when (raw.size) {
            1 -> ReferenceCompletion.Project(raw[0])
            2 -> {
                if (raw[0].isEmpty() || raw[0] == "*" || raw[0] == "**") return null
                val project = runCatching { decode(raw[0], body) }.getOrNull() ?: return null
                ReferenceCompletion.Key(raw[1], project, "/")
            }
            else -> null
        }
    }

    override val allowsSpaces: Boolean get() = true

    /** A project by its name, by its ID when the name can't be written as one segment unencoded. */
    override fun projectName(project: ProviderProject): String =
        project.name.takeIf { it.isNotBlank() && it == encode(it) } ?: project.id

    override fun formatSegment(name: String): String = encode(name)

    private fun allowedRaw(c: Char) = c.isLetterOrDigit() || c in "-_.@()+,:"

    /** [segment] as written in a reference: raw where it is safe (spaces inside it too), else percent-encoded (by code point). */
    fun encode(segment: String): String {
        if (segment == "*" || segment == "**") return segment.replace("*", "%2A")
        val first = segment.indexOfFirst { it != ' ' }
        val last = segment.indexOfLast { it != ' ' }
        val out = StringBuilder()
        var i = 0
        while (i < segment.length) {
            val text = String(Character.toChars(segment.codePointAt(i)))
            val c = text[0]
            if (text.length == 1 && (allowedRaw(c) || c == ' ' && i in first..last)) out.append(c)
            else text.toByteArray(StandardCharsets.UTF_8).forEach { out.append('%').append("%02X".format(it.toInt() and 0xFF)) }
            i += text.length
        }
        return out.toString()
    }

    private fun decode(segment: String, original: String): String =
        if ('%' !in segment) segment
        else try {
            URLDecoder.decode(segment.replace("+", "%2B"), StandardCharsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Reference '$original' has a malformed %-escape in '$segment'", e)
        }
}
