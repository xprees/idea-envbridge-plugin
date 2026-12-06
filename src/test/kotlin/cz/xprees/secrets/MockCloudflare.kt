package cz.xprees.secrets

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * A tiny fake Cloudflare API v4 (under `/client/v4`) for tests: token verification (user- and account-owned), accounts, Secrets
 * Store stores and secrets (paged, write-only: values are kept to assert on but never returned), duplicate, and Workers scripts
 * with their secrets. Every answer uses Cloudflare's envelope `{success, errors, messages, result, result_info}`.
 */
class MockCloudflare : AutoCloseable {
    data class Request(val method: String, val path: String, val query: Map<String, String>, val authorization: String?, val body: String)

    class Secret(val id: String, var name: String, var value: String, var comment: String, var scopes: List<String>?) {
        override fun toString() = "Secret($name)"
    }

    val requests = CopyOnWriteArrayList<Request>()

    /** User-owned tokens -> status. */
    val userTokens = ConcurrentHashMap(mapOf("cf-user-token" to "active", "cf-expired" to "expired"))

    /** Account-owned tokens -> their account (the user verify endpoint refuses them). */
    val accountTokens = ConcurrentHashMap(mapOf("cf-account-token" to ACCOUNT))

    /**
     * OAuth access tokens of a `wrangler login` (`cfoat_…`) that are currently valid: they work like an active user token, except
     * that the API token check refuses them; other `cfoat_` tokens get 401 "Invalid access token" (expired).
     */
    val oauthTokens: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Tokens that may not read the Secrets Store (403 there). */
    val noStorePermission: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Tokens that may only read (403 on writes). */
    val readOnlyTokens: MutableSet<String> = ConcurrentHashMap.newKeySet()

    val accounts = linkedMapOf(ACCOUNT to "Acme", OTHER_ACCOUNT to "Side project")

    /** account -> store id -> name. */
    val stores = ConcurrentHashMap(mapOf(ACCOUNT to linkedMapOf(STORE to "default_secrets_store")))

    /** store id -> secrets. */
    val storeSecrets: MutableMap<String, MutableList<Secret>> = ConcurrentHashMap(
        mapOf(
            STORE to CopyOnWriteArrayList(
                listOf(
                    Secret("a1".padEnd(32, '0'), "DB_PASSWORD", "store-db-pass", "production database", listOf("workers")),
                    Secret("a2".padEnd(32, '0'), "API_KEY", "store-api-key", "", null),
                ),
            ),
        ),
    )

    /** "account/script" -> secret name -> (type, value). */
    val workerSecrets: MutableMap<String, MutableMap<String, Pair<String, String>>> = ConcurrentHashMap(
        mapOf(
            "$ACCOUNT/api" to ConcurrentHashMap(mapOf("STRIPE_KEY" to ("secret_text" to "sk_live_worker"), "SIGNING" to ("secret_key" to "k"))),
            "$ACCOUNT/web" to ConcurrentHashMap(),
        ),
    )

    /** Echo the written value in the error of the next write (to check the client never shows it). */
    @Volatile
    var echoValueInNextError = false

    /** Names Cloudflare refuses to write (HTTP 400), alone or in a batch: for partial failures. */
    val refusedNames: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Answer with `success: false` and HTTP 200 on the next request. */
    @Volatile
    var failNextWithSuccessFalse = false

    private val ids = AtomicInteger(100)

    /** How many `secrets-bulk` requests were applied (each one new version of a Worker). */
    val bulkVersions = AtomicInteger()

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 8).apply {
        createContext("/") { exchange -> exchange.use { handle(it) } }
        start()
    }

    val baseUrl: String get() = "http://127.0.0.1:${server.address.port}/client/v4"

    override fun close() = server.stop(0)

    /** Every request body sent so far, for asserting where values went. */
    fun bodies(): String = requests.joinToString("\n") { it.body }

    private fun handle(exchange: HttpExchange) {
        val method = exchange.requestMethod
        val path = exchange.requestURI.rawPath.removePrefix("/client/v4")
        val query = exchange.requestURI.rawQuery.orEmpty().split('&').filter { it.isNotEmpty() }.associate {
            URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) to URLDecoder.decode(it.substringAfter('=', ""), StandardCharsets.UTF_8)
        }
        val authorization = exchange.requestHeaders.getFirst("Authorization")
        val body = exchange.requestBody.readAllBytes().toString(StandardCharsets.UTF_8)
        requests += Request(method, path, query, authorization, body)
        val token = authorization?.removePrefix("Bearer ")
        val segments = path.split('/').filter { it.isNotEmpty() }.map { URLDecoder.decode(it, StandardCharsets.UTF_8) }

        if (failNextWithSuccessFalse) {
            failNextWithSuccessFalse = false
            return respond(exchange, 200, """{"success":false,"errors":[{"code":7003,"message":"Could not route to the requested resource"}],"messages":[],"result":null}""")
        }

        // Token checks
        if (segments == listOf("user", "tokens", "verify")) {
            val status = userTokens[token] ?: return error(exchange, 401, 1000, "Invalid API Token")
            return ok(exchange, JsonObject().apply { addProperty("id", "tok0123456789"); addProperty("status", status) })
        }
        if (segments.size == 4 && segments[0] == "accounts" && segments[2] == "tokens" && segments[3] == "verify") {
            if (accountTokens[token] != segments[1]) return error(exchange, 401, 1000, "Invalid API Token")
            return ok(exchange, JsonObject().apply { addProperty("id", "acct0123456789"); addProperty("status", "active") })
        }
        val account = when {
            userTokens[token] == "active" -> null
            token in oauthTokens -> null
            token?.startsWith("cfoat_") == true -> return error(exchange, 401, 9109, "Invalid access token")
            accountTokens.containsKey(token) -> accountTokens[token]
            else -> return error(exchange, 403, 10000, "Authentication error")
        }
        if (segments == listOf("accounts")) {
            val visible = accounts.filterKeys { account == null || it == account }.map { (id, name) -> JsonObject().apply { addProperty("id", id); addProperty("name", name) } }
            return paged(exchange, visible, query)
        }
        if (segments.size < 2 || segments[0] != "accounts") return error(exchange, 404, 7003, "No route for that URI")
        val accountId = segments[1]
        if (account != null && account != accountId) return error(exchange, 403, 10000, "Authentication error")
        if (accountId !in accounts) return error(exchange, 404, 7003, "account not found")
        val rest = segments.drop(2)
        val write = method != "GET"
        if (write && token in readOnlyTokens) return error(exchange, 403, 10000, "Authentication error")

        when {
            rest.firstOrNull() == "secrets_store" -> {
                if (token in noStorePermission) return error(exchange, 403, 10000, "Authentication error")
                return secretsStore(exchange, method, accountId, rest.drop(1), query, body)
            }
            rest.take(2) == listOf("workers", "scripts") -> return workers(exchange, method, accountId, rest.drop(2), body)
        }
        error(exchange, 404, 7003, "No route for that URI")
    }

    private fun secretsStore(exchange: HttpExchange, method: String, account: String, rest: List<String>, query: Map<String, String>, body: String) {
        val accountStores = stores[account].orEmpty()
        if (rest == listOf("stores") && method == "GET") {
            return paged(exchange, accountStores.map { (id, name) -> JsonObject().apply { addProperty("id", id); addProperty("name", name); addProperty("created", "2026-01-01T00:00:00Z"); addProperty("modified", "2026-01-02T00:00:00Z") } }, query)
        }
        if (rest.size < 3 || rest[0] != "stores" || rest[2] != "secrets" || rest[1] !in accountStores) return error(exchange, 404, 1001, "store not found")
        val secrets = storeSecrets.getOrPut(rest[1]) { CopyOnWriteArrayList() }
        if (rest.size == 3) {
            when (method) {
                "GET" -> return paged(exchange, secrets.map { json(it, rest[1]) }, query)
                "POST" -> {
                    // All or nothing, checked before anything is created
                    val items = JsonParser.parseString(body).asJsonArray.map { it.asJsonObject }
                    for (o in items) {
                        val name = o.get("name").asString
                        val value = o.get("value").asString
                        if (echoValueInNextError) {
                            echoValueInNextError = false
                            return error(exchange, 400, 1002, "invalid secret value '$value' for $name")
                        }
                        if (name in refusedNames) return error(exchange, 400, 1005, "secret name $name is not allowed")
                        if (secrets.any { it.name == name }) return error(exchange, 409, 1003, "secret_name_already_exists")
                    }
                    val created = items.map { o ->
                        Secret(nextId(), o.get("name").asString, o.get("value").asString, o.get("comment")?.asString.orEmpty(), o.get("scopes")?.takeIf { it.isJsonArray }?.asJsonArray?.map { it.asString })
                            .also(secrets::add)
                    }
                    return ok(exchange, JsonArray().apply { created.forEach { add(json(it, rest[1])) } })
                }
            }
        }
        val secret = secrets.firstOrNull { it.id == rest.getOrNull(3) } ?: return error(exchange, 404, 1004, "secret not found")
        if (rest.size == 5 && rest[4] == "duplicate" && method == "POST") {
            val o = JsonParser.parseString(body).asJsonObject
            val name = o.get("name").asString
            if (secrets.any { it.name == name }) return error(exchange, 409, 1003, "secret_name_already_exists")
            val copy = Secret(nextId(), name, secret.value, o.get("comment")?.asString ?: secret.comment, o.get("scopes")?.takeIf { it.isJsonArray }?.asJsonArray?.map { it.asString } ?: secret.scopes)
            secrets += copy
            return ok(exchange, json(copy, rest[1]))
        }
        when (method) {
            "GET" -> return ok(exchange, json(secret, rest[1]))
            "PATCH" -> {
                val o = JsonParser.parseString(body).asJsonObject
                if (secret.name in refusedNames) return error(exchange, 400, 1005, "secret ${secret.name} can't be changed")
                o.get("value")?.let {
                    if (echoValueInNextError) {
                        echoValueInNextError = false
                        return error(exchange, 400, 1002, "bad value ${it.asString}")
                    }
                    secret.value = it.asString
                }
                o.get("comment")?.let { secret.comment = it.asString }
                if (o.has("scopes")) secret.scopes = o.get("scopes").takeIf { it.isJsonArray }?.asJsonArray?.map { it.asString }
                return ok(exchange, json(secret, rest[1]))
            }
            "DELETE" -> {
                if (secret.name in refusedNames) return error(exchange, 400, 1005, "secret ${secret.name} can't be deleted")
                secrets.remove(secret)
                return ok(exchange, JsonNull.INSTANCE)
            }
        }
        error(exchange, 405, 1000, "method not allowed")
    }

    private fun workers(exchange: HttpExchange, method: String, account: String, rest: List<String>, body: String) {
        if (rest.isEmpty() && method == "GET") {
            val scripts = workerSecrets.keys.filter { it.startsWith("$account/") }.sorted().map { key ->
                JsonObject().apply { addProperty("id", key.substringAfter('/')); addProperty("modified_on", "2026-02-01T00:00:00Z") }
            }
            return ok(exchange, JsonArray().apply { scripts.forEach(::add) })
        }
        val secrets = workerSecrets["$account/${rest[0]}"] ?: return error(exchange, 404, 10007, "This Worker does not exist on your account")
        if (rest.size == 2 && rest[1] == "secrets") {
            when (method) {
                "GET" -> return ok(exchange, JsonArray().apply {
                    secrets.toSortedMap().forEach { (name, v) -> add(JsonObject().apply { addProperty("name", name); addProperty("type", v.first) }) }
                })
                "PUT" -> {
                    val o = JsonParser.parseString(body).asJsonObject
                    val name = o.get("name").asString
                    val value = o.get("text").asString
                    if (echoValueInNextError) {
                        echoValueInNextError = false
                        return error(exchange, 400, 10021, "binding $name has invalid text $value")
                    }
                    if (name in refusedNames) return error(exchange, 400, 10021, "binding name $name is not allowed")
                    secrets[name] = o.get("type").asString to value
                    return ok(exchange, JsonObject().apply { addProperty("name", name); addProperty("type", "secret_text") })
                }
            }
        }
        if (rest.size == 2 && rest[1] == "secrets-bulk" && method == "PATCH") {
            // A JSON merge patch, applied all at once (one new version of the Worker)
            val patch = JsonParser.parseString(body).asJsonObject.getAsJsonObject("secrets")
            for ((name, v) in patch.entrySet()) {
                if (echoValueInNextError && !v.isJsonNull) {
                    echoValueInNextError = false
                    return error(exchange, 400, 10021, "binding $name has invalid text ${v.asJsonObject.get("text").asString}")
                }
                if (name in refusedNames) return error(exchange, 400, 10021, "binding name $name is not allowed")
            }
            bulkVersions.incrementAndGet()
            for ((name, v) in patch.entrySet()) {
                if (v.isJsonNull) secrets.remove(name) else secrets[name] = v.asJsonObject.get("type").asString to v.asJsonObject.get("text").asString
            }
            return ok(exchange, JsonObject().apply { secrets.forEach { (name, t) -> add(name, JsonObject().apply { addProperty("name", name); addProperty("type", t.first) }) } })
        }
        if (rest.size == 3 && rest[1] == "secrets" && method == "DELETE") {
            if (rest[2] in refusedNames) return error(exchange, 400, 10056, "secret ${rest[2]} can't be deleted")
            secrets.remove(rest[2]) ?: return error(exchange, 404, 10056, "secret not found")
            return ok(exchange, JsonNull.INSTANCE)
        }
        error(exchange, 404, 7003, "No route for that URI")
    }

    private fun nextId(): String = ids.incrementAndGet().toString().padStart(32, 'f')

    private fun json(secret: Secret, store: String) = JsonObject().apply {
        addProperty("id", secret.id)
        addProperty("name", secret.name)
        addProperty("comment", secret.comment)
        add("scopes", secret.scopes?.let { s -> JsonArray().apply { s.forEach(::add) } } ?: JsonNull.INSTANCE)
        addProperty("status", "active")
        addProperty("store_id", store)
        addProperty("created", "2026-03-01T10:00:00Z")
        addProperty("modified", "2026-03-02T10:00:00Z")
    }

    /** Cloudflare's page-numbered listing; per_page honoured, so tests can force several pages. */
    private fun paged(exchange: HttpExchange, items: List<JsonElement>, query: Map<String, String>) {
        val page = query["page"]?.toIntOrNull() ?: 1
        val perPage = (query["per_page"]?.toIntOrNull() ?: 20).coerceAtMost(maxPerPage)
        val slice = items.drop((page - 1) * perPage).take(perPage)
        val totalPages = if (items.isEmpty()) 0 else (items.size + perPage - 1) / perPage
        val envelope = JsonObject().apply {
            addProperty("success", true)
            add("errors", JsonArray())
            add("messages", JsonArray())
            add("result", JsonArray().apply { slice.forEach(::add) })
            add("result_info", JsonObject().apply {
                addProperty("page", page)
                addProperty("per_page", perPage)
                addProperty("count", slice.size)
                addProperty("total_count", items.size)
                addProperty("total_pages", totalPages)
            })
        }
        respond(exchange, 200, envelope.toString())
    }

    /** The largest page the mock serves (smaller than the client's, so listings span pages). */
    @Volatile
    var maxPerPage = 50

    private fun ok(exchange: HttpExchange, result: JsonElement) = respond(
        exchange,
        200,
        JsonObject().apply {
            addProperty("success", true)
            add("errors", JsonArray())
            add("messages", JsonArray())
            add("result", result)
        }.toString(),
    )

    private fun error(exchange: HttpExchange, status: Int, code: Int, message: String) = respond(
        exchange,
        status,
        JsonObject().apply {
            addProperty("success", false)
            add("errors", JsonArray().apply { add(JsonObject().apply { addProperty("code", code); addProperty("message", message) }) })
            add("messages", JsonArray())
            add("result", JsonNull.INSTANCE)
        }.toString(),
    )

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    companion object {
        const val ACCOUNT = "0123456789abcdef0123456789abcdef"
        const val OTHER_ACCOUNT = "fedcba9876543210fedcba9876543210"
        const val STORE = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
    }
}
