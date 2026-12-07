package cz.xprees.secrets.bitwarden

import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.diagnostic.logger
import cz.xprees.secrets.core.model.SecretConnection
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
import java.util.UUID

/**
 * The addresses of a Bitwarden server. The official cloud has separate hosts (`vault.bitwarden.com` for the web vault,
 * `identity.bitwarden.com`, `api.bitwarden.com`; the same under `bitwarden.eu`); a self-hosted Bitwarden or Vaultwarden serves
 * everything under one base URL (`<base>/identity`, `<base>/api`).
 */
data class BitwardenUrls(val webVault: String, val identity: String, val api: String) {
    companion object {
        const val US = "https://vault.bitwarden.com"
        const val EU = "https://vault.bitwarden.eu"

        fun of(baseUrl: String): BitwardenUrls {
            val base = baseUrl.trimEnd('/')
            val host = runCatching { URI(base).host?.lowercase() }.getOrNull()
            return when (host) {
                "vault.bitwarden.com", "bitwarden.com" -> BitwardenUrls(US, "https://identity.bitwarden.com", "https://api.bitwarden.com")
                "vault.bitwarden.eu", "bitwarden.eu" -> BitwardenUrls(EU, "https://identity.bitwarden.eu", "https://api.bitwarden.eu")
                else -> BitwardenUrls(base, "$base/identity", "$base/api")
            }
        }
    }
}

/**
 * The Bitwarden API calls the native client makes, on the JDK's HttpClient set up like the plugin's other clients: the IDE's
 * proxy and trusted certificates, no redirects (they could carry a token elsewhere), HTTP/1.1, fixed timeouts.
 *
 * Every request carries the device headers Bitwarden's clients send (`Device-Type`, `Bitwarden-Client-Name: cli`,
 * `Bitwarden-Client-Version`), and token requests the device's type, identifier (a UUID stable per connection, see
 * [deviceId]) and name. Tokens travel only in the `Authorization` header or a form body, never in a URL; neither request nor
 * response bodies are logged, and errors show only the server's message.
 */
class BitwardenApi(val urls: BitwardenUrls, private val deviceIdentifier: String) {

    class Response(val status: Int, val body: String) {
        val isSuccess: Boolean get() = status in 200..299

        fun json(): JsonElement = if (body.isBlank()) JsonNull.INSTANCE else try {
            JsonParser.parseString(body)
        } catch (e: Exception) {
            throw SecretProviderException(Kind.SERVER, "The Bitwarden server sent an unexpected response (not JSON)", e)
        }

        fun obj(what: String): JsonObject = json().takeIf { it.isJsonObject }?.asJsonObject
            ?: throw SecretProviderException(Kind.SERVER, "$what: the Bitwarden server sent an unexpected response")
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

    // ---- Identity ------------------------------------------------------------------------------------------------------

    /**
     * The account's KDF settings: `POST /identity/accounts/prelogin/password` (Bitwarden's current endpoint, also in Vaultwarden
     * 1.35+), else the older `/accounts/prelogin` both servers still answer.
     */
    fun prelogin(email: String): BitwardenCrypto.Kdf {
        val body = JsonObject().apply { addProperty("email", email) }.toString()
        var response = send("POST", "${urls.identity}/accounts/prelogin/password", json = body)
        if (response.status == 404 || response.status == 405) response = send("POST", "${urls.identity}/accounts/prelogin", json = body)
        if (!response.isSuccess) throw failure(response, "Reading the account's key derivation settings")
        val o = response.obj("Prelogin")
        val settings = o.ci("kdfSettings")?.takeIf { it.isJsonObject }?.asJsonObject
        return if (settings != null) {
            BitwardenCrypto.Kdf.of(settings.int("kdfType") ?: 0, settings.int("iterations") ?: 0, settings.int("memory"), settings.int("parallelism"))
        } else {
            BitwardenCrypto.Kdf.of(o.int("kdf") ?: 0, o.int("kdfIterations") ?: 0, o.int("kdfMemory"), o.int("kdfParallelism"))
        }
    }

    /** `POST /identity/connect/token` with [form] plus the device parameters. Returns the raw response (callers read 2FA etc.). */
    fun token(form: Map<String, String?>, email: String? = null): Response {
        val full = LinkedHashMap(form).apply {
            put("deviceType", deviceType().toString())
            put("deviceIdentifier", deviceIdentifier)
            put("deviceName", DEVICE_NAME)
        }
        val headers = buildMap {
            // Bitwarden's identity server asks for the email, base64url-encoded, on password grants
            email?.let { put("Auth-Email", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it.toByteArray(StandardCharsets.UTF_8))) }
        }
        return send("POST", "${urls.identity}/connect/token", form = full, headers = headers)
    }

    /** Asks the server to email a two-step login code (`POST /api/two-factor/send-email-login`). */
    fun sendEmailLoginCode(email: String, masterPasswordHash: String?, ssoEmail2FaSessionToken: String?) {
        val body = JsonObject().apply {
            addProperty("email", email)
            masterPasswordHash?.let { addProperty("masterPasswordHash", it) }
            ssoEmail2FaSessionToken?.let { addProperty("ssoEmail2FaSessionToken", it) }
            addProperty("deviceIdentifier", deviceIdentifier)
        }.toString()
        val response = send("POST", "${urls.api}/two-factor/send-email-login", json = body)
        if (!response.isSuccess) throw failure(response, "Sending the two-step login code by email")
    }

    // ---- API -----------------------------------------------------------------------------------------------------------

    fun get(path: String, token: String, what: String): Response = send("GET", "${urls.api}$path", bearer = token).also { check(it, what) }

    fun put(path: String, token: String, body: JsonObject, what: String): Response =
        send("PUT", "${urls.api}$path", bearer = token, json = body.toString()).also { check(it, what) }

    fun post(path: String, token: String, body: JsonObject, what: String): Response =
        send("POST", "${urls.api}$path", bearer = token, json = body.toString()).also { check(it, what) }

    private fun check(response: Response, what: String) {
        if (!response.isSuccess) throw failure(response, what)
    }

    /** Sends a request; [form] is URL-encoded, [json] sent as is. Bodies are never logged. */
    fun send(
        method: String,
        url: String,
        bearer: String? = null,
        json: String? = null,
        form: Map<String, String?>? = null,
        headers: Map<String, String> = emptyMap(),
    ): Response {
        val body = when {
            form != null -> form.filterValues { it != null }.entries.joinToString("&") { (k, v) -> "${enc(k)}=${enc(v!!)}" }
            else -> json
        }
        val uri = URI.create(url)
        // Checked again here, not only when the address was entered: an identity / API URL saved before the rule existed
        if (!isSecureTarget(uri)) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "Refusing to send credentials to ${uri.scheme}://${uri.host}: use an https:// address (http:// only for a local server).",
            )
        }
        val request = HttpRequest.newBuilder(uri)
            .timeout(Duration.ofMillis(READ_TIMEOUT_MS))
            .header("Accept", "application/json")
            .header("Device-Type", deviceType().toString())
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "EnvBridge-IntelliJ")
            .apply {
                bearer?.let { header("Authorization", "Bearer $it") }
                headers.forEach { (k, v) -> header(k, v) }
                when {
                    form != null -> header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
                    json != null -> header("Content-Type", "application/json; charset=utf-8")
                }
            }
            .method(method, if (body != null) HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8) else HttpRequest.BodyPublishers.noBody())
            .build()
        return try {
            val response = client.send(request, HttpResponse.BodyHandlers.ofString())
            Response(response.statusCode(), response.body().orEmpty())
        } catch (e: IOException) {
            LOG.debug("Request to ${url.substringBefore('?')} failed: ${e.javaClass.simpleName}")
            throw SecretProviderException(Kind.NETWORK, NetworkErrors.describe(urls.webVault, e), e)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SecretProviderException(Kind.CANCELLED, "Cancelled", e)
        }
    }

    companion object {
        private val LOG = logger<BitwardenApi>()
        const val CONNECT_TIMEOUT_MS = 10_000L
        const val READ_TIMEOUT_MS = 60_000L

        /** `https://` to any host, plain `http://` only to a loopback address (the same rule as a connection's base URL). */
        fun isSecureTarget(uri: URI): Boolean {
            val host = uri.host ?: return false
            return when (uri.scheme?.lowercase()) {
                "https" -> true
                "http" -> SecretConnection.isLoopback(host)
                else -> false
            }
        }

        /** The registered OAuth client EnvBridge signs in as: Bitwarden's CLI client (`cli`), as the `bw` CLI does. */
        const val CLIENT_ID = "cli"
        const val CLIENT_NAME = "cli"

        /** The `bw` CLI release whose protocol this client follows (servers such as Vaultwarden gate features on it). */
        const val CLIENT_VERSION = "2026.11.1"

        /** How the device appears in the account's device list. */
        const val DEVICE_NAME = "EnvBridge"

        private const val MAX_DETAIL = 300

        /** Bitwarden's device types for its CLI: Windows 23, macOS 24, Linux 25. */
        fun deviceType(): Int {
            val os = System.getProperty("os.name").orEmpty().lowercase()
            return when {
                os.startsWith("windows") -> 23
                os.startsWith("mac") -> 24
                else -> 25
            }
        }

        /**
         * The device identifier of a connection: a UUID derived from the connection's ID (stored in the settings), so it stays
         * the same across sign-ins and IDE restarts (the server remembers known devices) without sending the ID itself.
         */
        fun deviceId(connectionId: String): String = UUID.nameUUIDFromBytes("envbridge-bitwarden-device:$connectionId".toByteArray(StandardCharsets.UTF_8)).toString()

        private fun enc(value: String) = URLEncoder.encode(value, StandardCharsets.UTF_8)

        /** A JSON member by name, ignoring case (the identity server answers in PascalCase, the API in camelCase). */
        fun JsonObject.ci(name: String): JsonElement? =
            get(name) ?: entrySet().firstOrNull { it.key.equals(name, ignoreCase = true) }?.value

        fun JsonObject.str(name: String): String? = ci(name)?.takeIf { it.isJsonPrimitive }?.asString

        fun JsonObject.int(name: String): Int? = ci(name)?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() }

        fun JsonObject.objOrNull(name: String): JsonObject? = ci(name)?.takeIf { it.isJsonObject }?.asJsonObject

        /** The readable message of an error response (`ErrorModel.Message`, `message`, `error_description`), shortened. */
        fun message(response: Response): String? {
            val o = runCatching { JsonParser.parseString(response.body).asJsonObject }.getOrNull() ?: return null
            val text = o.objOrNull("ErrorModel")?.str("Message")
                ?: o.str("message")
                ?: o.str("error_description")
                ?: o.objOrNull("validationErrors")?.entrySet()?.flatMap { e -> e.value.takeIf { it.isJsonArray }?.asJsonArray?.map { it.asString }.orEmpty() }?.joinToString("; ")
            return text?.replace(Regex("\\s+"), " ")?.take(MAX_DETAIL)?.takeIf { it.isNotBlank() }
        }

        /** An error response as a [SecretProviderException]: only the server's message is shown, never the rest of the body. */
        fun failure(response: Response, what: String): SecretProviderException {
            val detail = message(response)?.let { ": $it" }.orEmpty()
            val kind = when (response.status) {
                401 -> Kind.AUTH_REQUIRED
                403 -> Kind.FORBIDDEN
                404 -> Kind.NOT_FOUND
                429 -> Kind.SERVER
                in 300..499 -> Kind.CONFIGURATION
                else -> Kind.SERVER
            }
            val text = when (response.status) {
                in 300..399 -> "$what: the server redirected the request; check the connection's address"
                401 -> "$what: not signed in, or the session expired$detail"
                403 -> "$what: access denied$detail"
                404 -> "$what: not found$detail"
                429 -> "$what: the server rate-limited the request; try again in a moment"
                else -> "$what failed (HTTP ${response.status})$detail"
            }
            return SecretProviderException(kind, text)
        }
    }
}
