package cz.xprees.secrets.cloudflare

import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.ReferenceGrammar
import cz.xprees.secrets.core.reference.ReferenceSyntax
import cz.xprees.secrets.core.reference.SecretReference

/**
 * Names of Cloudflare secrets. They say **which** secret is meant (the tool window's *Copy Reference*, later the Wrangler
 * editor support), but never resolve to a value: Cloudflare doesn't return values, so launches leave these references out
 * with a warning (see [cz.xprees.secrets.core.provider.SecretProvider.readsValues]).
 *
 * ```
 * cloudflare://store/<store>/<NAME>      a Secrets Store secret (the store by its ID or name)
 * cloudflare://worker/<script>/<NAME>    a secret of a Worker script
 * cloudflare://store/<store>/(star)      every secret of a store (a scope; also left out of launches)
 * ...?account=<account ID>&connection=<name>
 * ```
 *
 * Mapping: the account is the EnvBridge project ([SecretReference.projectId]), `store:<store>` or `worker:<script>` the
 * environment, the secret's name the key; there are no folders. One scheme for both kinds because one provider has one scheme.
 */
object CloudflareGrammar : ReferenceGrammar {
    const val SCHEME = "cloudflare"
    const val STORE = "store"
    const val WORKER = "worker"

    private val PARAMETERS = setOf("account", "connection")

    /** The environment slug of a store ([STORE]) or Worker ([WORKER]) named [target]. */
    fun environment(kind: String, target: String) = "$kind:$target"

    /** (kind, target) of an environment slug made by [environment], or null. */
    fun parseEnvironment(environment: String): Pair<String, String>? {
        val kind = environment.substringBefore(':', "")
        val target = environment.substringAfter(':', "")
        return (kind to target).takeIf { (kind == STORE || kind == WORKER) && target.isNotEmpty() }
    }

    override fun parse(scheme: String, body: String, original: String): SecretReference {
        val (pathPart, queryPart) = body.split('?', limit = 2).let { it[0] to it.getOrNull(1) }
        val query = ReferenceSyntax.parseQuery(queryPart)
        val unknown = query.keys - PARAMETERS
        require(unknown.isEmpty()) { "Unknown parameter(s) ${unknown.joinToString()} in '$original' (only ?account= and ?connection= are supported)" }
        val raw = pathPart.split('/')
        require(raw.size == 3 && raw.none { it.isEmpty() }) {
            "Write $scheme://store/<store>/<NAME> or $scheme://worker/<worker>/<NAME> (in '$original')"
        }
        val kind = raw[0].lowercase()
        require(kind == STORE || kind == WORKER) { "In '$original', the first segment is store or worker" }
        val segments = raw.map(ReferenceSyntax::decodeSegment)
        require(segments.none { it.isBlank() || it.any(Char::isWhitespace) }) { "Reference '$original' contains whitespace" }
        require(raw[1] != "*" && raw[1] != "**") { "In '$original', * may only be the last segment" }
        val last = raw[2]
        return SecretReference(
            scheme,
            key = segments[2].takeIf { last != "*" && last != "**" },
            environment = environment(kind, segments[1]),
            projectId = query["account"]?.ifBlank { null },
            connectionId = query["connection"]?.ifBlank { null },
        )
    }

    override fun format(reference: SecretReference): String = buildString {
        append(reference.scheme).append("://")
        val (kind, target) = reference.environment?.let(::parseEnvironment) ?: (STORE to "?")
        append(kind).append('/').append(ReferenceSyntax.encodeSegment(target)).append('/')
        append(reference.key?.let(ReferenceSyntax::encodeSegment) ?: "*")
        append(
            ReferenceSyntax.formatQuery(
                listOfNotNull(reference.projectId?.let { "account" to it }, reference.connectionId?.let { "connection" to it }),
            ),
        )
    }

    /** The account is left out only when it is the one [defaults] names (a Cloudflare connection is never bound, so rarely). */
    override fun build(scheme: String, scope: SecretScope, key: String?, defaults: SecretReference.Defaults?): SecretReference =
        SecretReference(scheme, key = key, environment = scope.environment, projectId = scope.projectId.takeIf { it != defaults?.projectId })

    // A Cloudflare connection can't be bound: no reference reads "the bound" store or Worker
    override fun boundReference(scheme: String, bound: SecretScope?, key: String?): SecretReference? = null

    // Completion of Cloudflare names comes with the Wrangler editor support (a later version), not inside references
    override fun completionContext(body: String): ReferenceCompletion? = null
}
