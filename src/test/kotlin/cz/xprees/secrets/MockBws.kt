package cz.xprees.secrets

import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.bws.BwsAccessToken
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * A fake Bitwarden Secrets Manager server, laid out like a self-hosted one (`<base>/identity`, `<base>/api`): the machine
 * account login (client credentials, answering with the organization's key encrypted with the access token's key), projects,
 * the secrets sync, and secret writes. Its organization, its key and one secret are the Bitwarden SDK's own test vector
 * (bitwarden-sm 4.0.0 `test_access_token_login`): [SDK_TOKEN] signs in with the SDK's `encrypted_payload`, and the SDK's
 * encrypted secret (key, value and note all "TEST", in no project) is served as the SDK recorded it.
 */
class MockBws : AutoCloseable {
    data class Request(val method: String, val path: String, val query: String?, val authorization: String?, val body: String)

    /** A machine account's access token, by client ID: its client secret and 16-byte encryption key. */
    class Token(val clientSecret: String, val encryptionKey: ByteArray, val payload: String? = null)

    /** A secret, in plain text; [raw] serves these encrypted strings instead of encrypting key / value / note. */
    data class Secret(
        val id: String,
        var key: String,
        var value: String,
        var note: String,
        var projectId: String?,
        val creationDate: String,
        var raw: Triple<String, String, String>? = null,
    )

    val requests = CopyOnWriteArrayList<Request>()

    val tokens = ConcurrentHashMap<String, Token>()

    /** The organization's key (decrypted from the SDK's payload). */
    val organizationKey: SymmetricKey

    /** Project ID -> name. */
    val projects = ConcurrentHashMap<String, String>()

    /** Projects the machine account may write; null: all. */
    @Volatile
    var writable: Set<String>? = null

    val secrets = CopyOnWriteArrayList<Secret>()

    /** Access tokens issued (JWT -> expiry); [expireTokens] makes the server refuse them. */
    private val jwts = ConcurrentHashMap<String, Long>()

    @Volatile
    var expiresIn = 3600

    val logins = AtomicInteger()

    @Volatile
    private var changedAt: Instant = Instant.now()

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 8).apply {
        createContext("/") { exchange -> exchange.use { handle(it) } }
        start()
    }

    val baseUrl: String get() = "http://127.0.0.1:${server.address.port}"

    init {
        val sdk = BwsAccessToken.parse(SDK_TOKEN)
        organizationKey = try {
            val json = JsonParser.parseString(String(BitwardenCrypto.decrypt(SDK_PAYLOAD, sdk.key), StandardCharsets.UTF_8)).asJsonObject
            SymmetricKey.of(Base64.getDecoder().decode(json.get("encryptionKey").asString))
        } finally {
            sdk.key.wipe()
        }
        tokens[sdk.id] = Token(sdk.clientSecret, Base64.getDecoder().decode("X8vbvA0bduihIDe/qrzIQQ=="), payload = SDK_PAYLOAD)
        projects[BACKEND] = "Backend"
        projects[WEB] = "Web"
        secrets += Secret(BACKEND_DB_PASSWORD, "DB_PASSWORD", "backend-pass", "rotated monthly", BACKEND, "2024-01-01T10:00:00Z")
        secrets += Secret(UUID.randomUUID().toString(), "DB_HOST", "db.internal", "", BACKEND, "2024-01-02T10:00:00Z")
        secrets += Secret(UUID.randomUUID().toString(), "PUBLIC_URL", "https://example.com", "", WEB, "2024-01-03T10:00:00Z")
        secrets += Secret(SDK_SECRET, "TEST", "TEST", "TEST", null, "2023-01-26T21:46:02.2182556Z", Triple(SDK_KEY, SDK_VALUE, SDK_NOTE))
    }

    /** A new access token for this organization (`0.<id>.<secret>:<key>`). */
    fun newToken(): String {
        val id = UUID.randomUUID().toString()
        val key = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
        val secret = "secret" + System.nanoTime()
        tokens[id] = Token(secret, key)
        return "0.$id.$secret:" + Base64.getEncoder().encodeToString(key)
    }

    /** Refuses every access token issued so far (as after they expire), so the client signs in again. */
    fun expireTokens() = jwts.clear()

    fun changed() {
        changedAt = Instant.now()
    }

    override fun close() = server.stop(0)

    fun secret(projectId: String?, key: String): Secret? = secrets.firstOrNull { it.projectId == projectId && it.key == key }

    private fun jwt(clientId: String): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val header = enc.encodeToString("""{"alg":"none","typ":"at+jwt"}""".toByteArray())
        val claims = JsonObject().apply {
            addProperty("client_id", clientId)
            addProperty("organization", ORGANIZATION)
            addProperty("exp", Instant.now().epochSecond + expiresIn)
            add("scope", JsonArray().apply { add("api.secrets") })
            addProperty("jti", UUID.randomUUID().toString())
        }
        return header + "." + enc.encodeToString(claims.toString().toByteArray()) + ".sig"
    }

    private fun encrypt(text: String) = BitwardenCrypto.encryptString(text, organizationKey)

    private fun decrypt(text: String): String {
        require(text.startsWith("2.")) { "not a type 2 EncString" }
        return BitwardenCrypto.decryptString(text, organizationKey)
    }

    private fun secretJson(s: Secret) = JsonObject().apply {
        addProperty("object", "secret")
        addProperty("id", s.id)
        addProperty("organizationId", ORGANIZATION)
        addProperty("key", s.raw?.first ?: encrypt(s.key))
        addProperty("value", s.raw?.second ?: encrypt(s.value))
        addProperty("note", s.raw?.third ?: encrypt(s.note))
        addProperty("creationDate", s.creationDate)
        addProperty("revisionDate", s.creationDate)
        add("projects", JsonArray().apply { s.projectId?.let { p -> add(JsonObject().apply { addProperty("id", p); addProperty("name", encrypt(projects[p].orEmpty())) }) } })
    }

    private fun handle(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        val method = exchange.requestMethod
        val authorization = exchange.requestHeaders.getFirst("Authorization")
        val body = exchange.requestBody.readAllBytes().toString(StandardCharsets.UTF_8)
        requests += Request(method, path, exchange.requestURI.rawQuery, authorization, body)

        if (path == "/identity/connect/token" && method == "POST") {
            val form = body.split('&').filter { it.isNotEmpty() }.associate {
                val (k, v) = it.split('=', limit = 2).let { p -> p[0] to p.getOrElse(1) { "" } }
                URLDecoder.decode(k, StandardCharsets.UTF_8) to URLDecoder.decode(v, StandardCharsets.UTF_8)
            }
            val token = tokens[form["client_id"]]
            if (form["grant_type"] != "client_credentials" || form["scope"] != "api.secrets" || token == null || token.clientSecret != form["client_secret"]) {
                return respond(exchange, 400, """{"error":"invalid_client"}""")
            }
            logins.incrementAndGet()
            val jwt = jwt(form["client_id"]!!)
            jwts[jwt] = Instant.now().epochSecond + expiresIn
            val payload = token.payload ?: run {
                val key = BwsAccessToken.shareableKey(token.encryptionKey, "accesstoken", "sm-access-token")
                val plain = """{"encryptionKey":"${Base64.getEncoder().encodeToString(organizationKey.bytes())}"}"""
                BitwardenCrypto.encryptString(plain, key)
            }
            return respond(
                exchange, 200,
                JsonObject().apply {
                    addProperty("access_token", jwt)
                    addProperty("expires_in", expiresIn)
                    addProperty("token_type", "Bearer")
                    addProperty("scope", "api.secrets")
                    addProperty("encrypted_payload", payload)
                }.toString(),
            )
        }

        if (!path.startsWith("/api/")) return respond(exchange, 404, error("Not found"))
        val jwt = authorization?.removePrefix("Bearer ")
        if (jwt == null || jwts[jwt]?.let { it > Instant.now().epochSecond } != true) return respond(exchange, 401, "")
        val api = path.removePrefix("/api")
        val org = "/organizations/$ORGANIZATION"

        when {
            api == "$org/projects" && method == "GET" -> respond(
                exchange, 200,
                JsonObject().apply {
                    add(
                        "data",
                        JsonArray().apply {
                            projects.forEach { (id, name) ->
                                add(JsonObject().apply { addProperty("id", id); addProperty("organizationId", ORGANIZATION); addProperty("name", encrypt(name)) })
                            }
                        },
                    )
                }.toString(),
            )

            api == "$org/secrets/sync" && method == "GET" -> {
                val since = exchange.requestURI.rawQuery?.substringAfter("lastSyncedDate=", "")?.takeIf { it.isNotEmpty() }
                    ?.let { Instant.parse(URLDecoder.decode(it, StandardCharsets.UTF_8)) }
                if (since != null && !since.isBefore(changedAt)) return respond(exchange, 200, """{"object":"secretsSync","hasChanges":false,"secrets":null}""")
                respond(
                    exchange, 200,
                    JsonObject().apply {
                        addProperty("hasChanges", true)
                        add("secrets", JsonObject().apply { add("data", JsonArray().apply { secrets.forEach { add(secretJson(it)) } }) })
                    }.toString(),
                )
            }

            api == "$org/secrets" && method == "POST" -> {
                val o = JsonParser.parseString(body).asJsonObject
                val projectIds = o.getAsJsonArray("projectIds").map { it.asString }
                if (projectIds.any { writable?.contains(it) == false }) return respond(exchange, 404, error("Resource not found."))
                val secret = Secret(
                    UUID.randomUUID().toString(), decrypt(o.get("key").asString), decrypt(o.get("value").asString), decrypt(o.get("note").asString),
                    projectIds.firstOrNull(), Instant.now().toString(),
                )
                secrets += secret
                changed()
                respond(exchange, 200, secretJson(secret).toString())
            }

            api.startsWith("/secrets/") && api != "/secrets/delete" && method == "PUT" -> {
                val secret = secrets.firstOrNull { it.id == api.removePrefix("/secrets/") } ?: return respond(exchange, 404, error("Resource not found."))
                val o = JsonParser.parseString(body).asJsonObject
                val projectIds = o.getAsJsonArray("projectIds").map { it.asString }
                if ((projectIds + listOfNotNull(secret.projectId)).any { writable?.contains(it) == false }) return respond(exchange, 404, error("Resource not found."))
                secret.key = decrypt(o.get("key").asString)
                secret.value = decrypt(o.get("value").asString)
                secret.note = decrypt(o.get("note").asString)
                secret.projectId = projectIds.firstOrNull()
                secret.raw = null
                changed()
                respond(exchange, 200, secretJson(secret).toString())
            }

            api == "/secrets/delete" && method == "POST" -> {
                val ids = JsonParser.parseString(body).asJsonArray.map { it.asString }
                val results = JsonArray()
                for (id in ids) {
                    val secret = secrets.firstOrNull { it.id == id }
                    val error = when {
                        secret == null -> "Secret not found."
                        secret.projectId != null && writable?.contains(secret.projectId) == false -> "access denied"
                        else -> null
                    }
                    if (error == null) secrets.remove(secret)
                    results.add(JsonObject().apply { addProperty("id", id); addProperty("error", error ?: "") })
                }
                changed()
                respond(exchange, 200, JsonObject().apply { add("data", results) }.toString())
            }

            else -> respond(exchange, 404, error("Not found"))
        }
    }

    private fun error(message: String) = """{"message":${Gson().toJson(message)},"validationErrors":null,"object":"error"}"""

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
        if (bytes.isNotEmpty()) exchange.responseBody.use { it.write(bytes) }
    }

    companion object {
        // The Bitwarden SDK's test vector (bitwarden-sm 4.0.0, client_secrets.rs test_access_token_login)
        const val SDK_TOKEN = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ=="
        const val SDK_PAYLOAD = "2.E9fE8+M/VWMfhhim1KlCbQ==|eLsHR484S/tJbIkM6spnG/HP65tj9A6Tba7kAAvUp+rYuQmGLixiOCfMsqt5OvBctDfvvr/AesBu7cZimPLyOEhqEAjn52jF0eaI38XZfeOG2VJl0LOf60Wkfh3ryAMvfvLj3G4ZCNYU8sNgoC2+IQ==|lNApuCQ4Pyakfo/wwuuajWNaEX/2MW8/3rjXB/V7n+k="
        const val ORGANIZATION = "f4e44a7f-1190-432a-9d4a-af96013127cb"
        const val SDK_SECRET = "15744a66-341a-4c62-af50-af960166b6bc"
        const val SDK_KEY = "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8="
        const val SDK_VALUE = "2.Gl34n9JYABC7V21qHcBzHg==|c1Ds244pob7i+8+MXe4++w==|Shimz/qKMYZmzSFWdeBzFb9dFz7oF6Uv9oqkws7rEe0="
        const val SDK_NOTE = "2.Cn9ABJy7+WfR4uUHwdYepg==|+nbJyU/6hSknoa5dcEJEUg==|1DTp/ZbwGO3L3RN+VMsCHz8XDr8egn/M5iSitGGysPA="

        const val BACKEND = "0b7e1c5a-0000-4000-8000-000000000001"
        const val WEB = "0b7e1c5a-0000-4000-8000-000000000002"
        const val BACKEND_DB_PASSWORD = "5ec5e7a1-0000-4000-8000-000000000001"
    }
}
