package cz.xprees.secrets.cloudflare

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.diagnostic.logger
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.NetworkErrors
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import java.io.IOException
import java.net.ProxySelector
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration

/**
 * Minimal HTTP client for the Cloudflare API v4 (`https://api.cloudflare.com/client/v4`, or the base URL of the connection), on
 * the JDK's HttpClient set up like the rest of the plugin: the IDE's proxy and trusted certificates, no redirects, fixed
 * timeouts, HTTP/1.1.
 *
 * Every answer is Cloudflare's envelope `{success, errors: [{code, message}], messages, result, result_info}`: [call] returns
 * `result` of a successful one and turns anything else into a [SecretProviderException].
 *
 * Security: requests only ever go to [baseUrl]; the API token travels only in the `Authorization` header (never in a URL or
 * on a command line); secret values only in request bodies; redirects are not followed; neither request nor response bodies are
 * logged, and error texts are built from Cloudflare's `errors[].message` only, with every value being written masked out.
 *
 * [renew], when given (the short-lived token of the *Wrangler login* method), is asked for a new token after Cloudflare refused
 * the token ([refusedToken]), and the request is sent once more with it; Cloudflare didn't act on a request whose token it
 * refused, so sending it again is safe.
 */
class CloudflareHttp(val baseUrl: String, private val renew: ((String) -> String?)? = null) {

    class Response(val status: Int, val body: String, val headers: Map<String, List<String>> = emptyMap()) {
        val isSuccess: Boolean get() = status in 200..299

        fun header(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull()

        /** The envelope, or null when the body isn't a JSON object. */
        fun envelope(): JsonObject? = runCatching { JsonParser.parseString(body).takeIf { it.isJsonObject }?.asJsonObject }.getOrNull()
    }

    private val client: HttpClient by lazy {
        HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofMillis(CONNECT_TIMEOUT_MS))
            .proxy(ProxySelector.getDefault() ?: ProxySelector.of(null))
            .apply { runCatching { com.intellij.util.net.ssl.CertificateManager.getInstance().sslContext }.getOrNull()?.let(::sslContext) }
            .build()
    }

    /** Sends [method] to [path] (below the base URL, `/accounts/…`) with the bearer [token] and the JSON body [json] (if any). */
    fun send(method: String, path: String, token: String, query: Map<String, String?> = emptyMap(), json: String? = null): Response {
        val response = sendOnce(method, path, token, query, json)
        if (renew == null || !refusedToken(response)) return response
        val fresh = renew.invoke(token) ?: return response
        return sendOnce(method, path, fresh, query, json)
    }

    private fun sendOnce(method: String, path: String, token: String, query: Map<String, String?>, json: String?): Response {
        val target = url(path, query)
        val request = HttpRequest.newBuilder(URI.create(target))
            .timeout(Duration.ofMillis(READ_TIMEOUT_MS))
            .header("Accept", "application/json")
            .header("User-Agent", USER_AGENT)
            .header("Authorization", "Bearer $token")
            .apply { if (json != null) header("Content-Type", "application/json") }
            .method(method, if (json != null) HttpRequest.BodyPublishers.ofString(json) else HttpRequest.BodyPublishers.noBody())
            .build()
        return try {
            val response = client.send(request, HttpResponse.BodyHandlers.ofString())
            Response(response.statusCode(), response.body().orEmpty(), response.headers().map())
        } catch (e: IOException) {
            LOG.debug("Request to ${target.substringBefore('?')} failed: ${e.javaClass.simpleName}")
            throw SecretProviderException(Kind.NETWORK, NetworkErrors.describe(baseUrl, e), e)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SecretProviderException(Kind.CANCELLED, "Cancelled", e)
        }
    }

    /**
     * Sends a request and returns the envelope's `result` (JSON null when there is none) of a successful answer. [what] names the
     * action in error messages; [redact] are values sent in the request, masked out of any error text.
     */
    fun call(
        method: String,
        path: String,
        token: String,
        what: String,
        query: Map<String, String?> = emptyMap(),
        json: String? = null,
        redact: Collection<String> = emptyList(),
    ): JsonElement = callEnvelope(method, path, token, what, query, json, redact).get("result") ?: com.google.gson.JsonNull.INSTANCE

    /** [call], returning the whole envelope (for `result_info`). */
    fun callEnvelope(
        method: String,
        path: String,
        token: String,
        what: String,
        query: Map<String, String?> = emptyMap(),
        json: String? = null,
        redact: Collection<String> = emptyList(),
    ): JsonObject {
        val response = send(method, path, token, query, json)
        val envelope = response.envelope()
        if (!response.isSuccess || envelope == null || envelope.get("success")?.takeIf { it.isJsonPrimitive }?.asBoolean == false) {
            throw failure(response, what, redact)
        }
        return envelope
    }

    /**
     * Every page of a page-numbered listing (`?page=&per_page=`; `result` an array): pages are read until one is empty or short,
     * or `result_info.total_pages` is reached, at most [MAX_PAGES].
     */
    fun pages(path: String, token: String, what: String, query: Map<String, String?> = emptyMap()): List<JsonObject> {
        val items = mutableListOf<JsonObject>()
        for (page in 1..MAX_PAGES) {
            val envelope = callEnvelope("GET", path, token, what, query + mapOf("page" to page.toString(), "per_page" to PER_PAGE.toString()))
            val result = envelope.get("result")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()
            result.forEach { if (it.isJsonObject) items += it.asJsonObject }
            val info = envelope.get("result_info")?.takeIf { it.isJsonObject }?.asJsonObject
            val totalPages = info?.get("total_pages")?.takeIf { it.isJsonPrimitive }?.asInt
            val perPage = info?.get("per_page")?.takeIf { it.isJsonPrimitive }?.asInt ?: PER_PAGE
            if (result.size() == 0 || result.size() < perPage || (totalPages != null && page >= totalPages)) break
        }
        return items
    }

    fun url(path: String, query: Map<String, String?> = emptyMap()): String = buildString {
        append(baseUrl.trimEnd('/'))
        append(if (path.startsWith('/')) path else "/$path")
        val params = query.filterValues { it != null }
        if (params.isNotEmpty()) append('?').append(params.entries.joinToString("&") { (k, v) -> "${enc(k)}=${enc(v!!)}" })
    }

    companion object {
        private val LOG = logger<CloudflareHttp>()
        const val CONNECT_TIMEOUT_MS = 10_000L
        const val READ_TIMEOUT_MS = 30_000L
        private const val USER_AGENT = "EnvBridge-IntelliJ"

        const val PER_PAGE = 50
        const val MAX_PAGES = 40

        /** At most this much of Cloudflare's messages is shown. */
        private const val MAX_DETAIL = 300

        private fun enc(value: String) = URLEncoder.encode(value, StandardCharsets.UTF_8)

        /** A path segment (a script or secret name), percent-encoded. */
        fun segment(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20")

        /**
         * Cloudflare's readable error messages (`errors: [{code, message}]`), as `message (code)` joined, with [redact] masked
         * out and capped; empty when there are none. Nothing else of the body is ever shown.
         */
        fun messages(response: Response, redact: Collection<String> = emptyList()): String {
            val errors = response.envelope()?.get("errors")?.takeIf { it.isJsonArray }?.asJsonArray ?: return ""
            val text = errors.mapNotNull { e ->
                val o = e.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
                val message = o.get("message")?.takeIf { it.isJsonPrimitive }?.asString ?: return@mapNotNull null
                val code = o.get("code")?.takeIf { it.isJsonPrimitive }?.asString
                if (code != null) "$message ($code)" else message
            }.joinToString("; ")
            return redacted(text, redact).let { if (it.length > MAX_DETAIL) it.take(MAX_DETAIL) + "…" else it }
        }

        /** [text] with every non-empty value of [redact] replaced by the mask. */
        fun redacted(text: String, redact: Collection<String>): String =
            redact.filter { it.isNotEmpty() }.sortedByDescending { it.length }.fold(text) { acc, value -> acc.replace(value, SecretValue.MASK) }

        /**
         * Whether Cloudflare refused the token itself: HTTP 401, or a 403 with an authentication error code (10000 "Authentication
         * error", 9109 "Invalid access token"; Cloudflare answers some expired or invalid tokens so). A 403 can also be a missing
         * permission, so the renewer decides whether a new token is worth asking for.
         */
        fun refusedToken(response: Response): Boolean =
            response.status == 401 || response.status == 403 && codes(response).any { it == 10000 || it == 9109 }

        /** Error codes of the envelope (`errors[].code`). */
        fun codes(response: Response): List<Int> = response.envelope()?.get("errors")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.mapNotNull { e -> e.takeIf { it.isJsonObject }?.asJsonObject?.get("code")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() } }
            .orEmpty()

        /** Turns a failed answer into the matching [SecretProviderException] (Cloudflare's messages only, values masked). */
        fun failure(response: Response, what: String, redact: Collection<String> = emptyList()): SecretProviderException {
            val messages = messages(response, redact)
            val detail = if (messages.isEmpty()) "" else ": $messages"
            val kind = when {
                response.status == 401 -> Kind.AUTH_REQUIRED
                response.status == 403 -> Kind.FORBIDDEN
                response.status == 404 -> Kind.NOT_FOUND
                response.status == 429 -> Kind.SERVER
                response.status in 300..499 -> Kind.CONFIGURATION
                response.isSuccess -> Kind.SERVER
                else -> Kind.SERVER
            }
            val text = when {
                response.status in 300..399 -> "$what: the server redirected the request; check the connection's API address"
                response.status == 401 -> "$what: Cloudflare refused the API token (revoked, expired or mistyped)$detail"
                response.status == 403 -> "$what: access denied$detail. ${CloudflareProvider.PERMISSIONS_HINT}"
                response.status == 404 -> "$what: not found$detail"
                response.status == 429 -> {
                    val retry = response.header("Retry-After")?.trim()?.toLongOrNull()
                    "$what: Cloudflare rate limited the request; " + (retry?.let { "retry in $it s" } ?: "retry in a moment")
                }
                response.isSuccess && response.envelope() == null -> "$what: Cloudflare sent an unexpected response (not JSON)"
                response.isSuccess -> "$what failed$detail"
                else -> "$what failed (HTTP ${response.status})$detail"
            }
            return SecretProviderException(kind, text)
        }
    }
}
