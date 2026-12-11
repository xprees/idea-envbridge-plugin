package cz.xprees.secrets

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList

/** A tiny fake Infisical instance for tests: machine identity login, projects, folders and secrets. */
class MockInfisical : AutoCloseable {
    data class Request(val method: String, val path: String, val query: Map<String, String>, val authorization: String?, val body: String)

    val requests = CopyOnWriteArrayList<Request>()

    /** Secrets created through the API: "env:path:KEY" -> value. Listings include them. */
    val created = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Secrets duplicated through the API: "env:path:KEY". */
    val duplicated = CopyOnWriteArrayList<String>()

    /** Secrets deleted through the API: "env:path:KEY". Deleting UNDELETABLE fails. */
    val deleted = CopyOnWriteArrayList<String>()

    /** Values changed through the API: "env:path:KEY" -> new value. */
    val updated = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Secrets renamed through the API (`newSecretName`): "env:path:OLD" -> NEW. Listings show them under the new name. */
    val renamed = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Environments created through the API: slug -> name. The project listing includes them. */
    val createdEnvironments = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** The project's environments as listed, in order: ID -> (slug, name). Creations, renames and deletions change it. */
    val environments: MutableMap<String, Pair<String, String>> =
        java.util.Collections.synchronizedMap(linkedMapOf("e1" to ("dev" to "Development"), "e2" to ("prod" to "Production")))

    /** Environments changed through the API: "ID:old slug->new slug:new name". */
    val renamedEnvironments = CopyOnWriteArrayList<String>()

    /** Environments deleted through the API, by ID. */
    val deletedEnvironments = CopyOnWriteArrayList<String>()

    /** Tags sent with writes (`tagIds`): "env:path:KEY" -> IDs. */
    val tagWrites = java.util.concurrent.ConcurrentHashMap<String, List<String>>()

    /** Rotations rotated through the API: "type/id". */
    val rotations = CopyOnWriteArrayList<String>()

    /** Refuse listing tags (403); answer the new tags route with 404 only (an older instance: `/api/v1/workspace/{id}/tags`). */
    @Volatile
    var tagsForbidden = false
    @Volatile
    var legacyTagsOnly = false

    /** Refuse listing secret rotations, or rotating them (403). */
    @Volatile
    var rotationsForbidden = false
    @Volatile
    var rotateForbidden = false

    /** Keys whose creation or change is refused (403), wherever they are. */
    val refusedKeys: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    /** Answer creations with a change request instead of creating the secret. */
    @Volatile
    var requireApproval = false

    /** Access tokens the server accepts; the login hands out the next one. */
    private var tokenCounter = 0
    private val validTokens = mutableSetOf<String>()

    @Volatile
    var clientId = "client-id"
    @Volatile
    var clientSecret = "client-secret"

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 8).apply {
        createContext("/") { exchange -> exchange.use { handle(it) } }
        start()
    }

    val baseUrl: String get() = "http://127.0.0.1:${server.address.port}"

    /** Called with each secrets listing before it is answered (tests hold a request in flight with it). */
    @Volatile
    var secretsGate: ((Request) -> Unit)? = null

    private val userEmails = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** A user session token (as the browser sign-in hands over) whose account is [email]. */
    fun issueUserToken(email: String): String {
        val token = synchronized(validTokens) { "user-token-${++tokenCounter}".also(validTokens::add) }
        userEmails[token] = email
        return token
    }

    /** Makes every token issued so far invalid (simulates an expired session). */
    fun expireTokens() = synchronized(validTokens) { validTokens.clear() }

    override fun close() = server.stop(0)

    private fun handle(exchange: HttpExchange) {
        val query = exchange.requestURI.rawQuery.orEmpty().split('&').filter { it.isNotEmpty() }.associate {
            val (k, v) = it.split('=', limit = 2).let { p -> p[0] to p.getOrElse(1) { "" } }
            URLDecoder.decode(k, StandardCharsets.UTF_8) to URLDecoder.decode(v, StandardCharsets.UTF_8)
        }
        val body = exchange.requestBody.readAllBytes().toString(StandardCharsets.UTF_8)
        val authorization = exchange.requestHeaders.getFirst("Authorization")
        val request = Request(exchange.requestMethod, exchange.requestURI.path, query, authorization, body)
        requests += request

        if (request.path == "/api/v1/auth/universal-auth/login") {
            if (!body.contains("\"$clientId\"") || !body.contains("\"$clientSecret\"")) return respond(exchange, 401, """{"message":"Invalid credentials"}""")
            val token = synchronized(validTokens) { "token-${++tokenCounter}".also(validTokens::add) }
            return respond(exchange, 200, """{"accessToken":"$token","expiresIn":7200,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}""")
        }
        val token = authorization?.removePrefix("Bearer ")
        if (token == null || synchronized(validTokens) { token !in validTokens }) return respond(exchange, 401, """{"message":"Token expired"}""")

        // A user (browser) session: checked, and its account read from the server
        if (request.method == "POST" && request.path == "/api/v1/auth/checkAuth") return respond(exchange, 200, """{"message":"Authenticated"}""")
        if (request.method == "GET" && request.path == "/api/v1/user") {
            val email = userEmails[token] ?: return respond(exchange, 403, """{"message":"Not a user session"}""")
            return respond(exchange, 200, """{"user":{"id":"u1","email":"$email","username":"$email"}}""")
        }

        if (request.method == "POST" && request.path.startsWith("/api/v4/secrets/") && request.path != "/api/v4/secrets/duplicate") {
            val key = URLDecoder.decode(request.path.removePrefix("/api/v4/secrets/"), StandardCharsets.UTF_8)
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            val env = json.get("environment").asString
            val path = json.get("secretPath").asString
            if (key in refusedKeys) return respond(exchange, 403, """{"message":"You are not allowed to create $key"}""")
            if (key in listOf("DB_PASSWORD", "API_KEY") && env == "dev" && path == "/") return respond(exchange, 400, """{"message":"Secret already exist"}""")
            if (requireApproval) return respond(exchange, 200, """{"approval":{"id":"a1","status":"open"}}""")
            json.getAsJsonArray("tagIds")?.let { ids -> tagWrites["$env:$path:$key"] = ids.map { it.asString } }
            created["$env:$path:$key"] = json.get("secretValue").asString
            return respond(exchange, 200, """{"secret":{"id":"s1","secretKey":"$key","environment":"$env","type":"shared"}}""")
        }
        if (request.method == "POST" && request.path == "/api/v4/secrets/duplicate") {
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            val keys = json.getAsJsonArray("secretIds").map { it.asString.removePrefix("id-") }
            val destination = "${json.get("destinationEnvironment").asString}:${json.get("destinationSecretPath").asString}"
            if (requireApproval) {
                val results = keys.joinToString(",") { """{"sourceSecretId":"id-$it","sourceSecretKey":"$it","approval":{"id":"a3"}}""" }
                return respond(exchange, 200, """{"results":[$results]}""")
            }
            keys.forEach { duplicated += "$destination:$it" }
            val results = keys.joinToString(",") { """{"sourceSecretId":"id-$it","sourceSecretKey":"$it","destinationSecretId":"d-$it"}""" }
            return respond(exchange, 200, """{"results":[$results]}""")
        }
        if (request.method == "DELETE" && request.path.startsWith("/api/v4/secrets/")) {
            val key = URLDecoder.decode(request.path.removePrefix("/api/v4/secrets/"), StandardCharsets.UTF_8)
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            if (key == "UNDELETABLE") return respond(exchange, 403, """{"message":"Forbidden"}""")
            deleted += "${json.get("environment").asString}:${json.get("secretPath").asString}:$key"
            return respond(exchange, 200, """{"secret":{"id":"id-$key","secretKey":"$key"}}""")
        }
        if (request.method == "PATCH" && request.path.startsWith("/api/v4/secrets/")) {
            val key = URLDecoder.decode(request.path.removePrefix("/api/v4/secrets/"), StandardCharsets.UTF_8)
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            val env = json.get("environment").asString
            val path = json.get("secretPath").asString
            if (key in refusedKeys) return respond(exchange, 403, """{"message":"You are not allowed to edit $key"}""")
            if (key == "MISSING") return respond(exchange, 404, """{"message":"Secret not found"}""")
            if (key == "DB_PASS" && path == "/tagged" && (json.has("secretValue") || json.has("newSecretName"))) {
                return respond(exchange, 400, """{"message":"Cannot update rotated secret name or value"}""")
            }
            if (requireApproval) return respond(exchange, 200, """{"approval":{"id":"a2","status":"open"}}""")
            json.getAsJsonArray("tagIds")?.let { ids -> tagWrites["$env:$path:$key"] = ids.map { it.asString } }
            val newName = json.get("newSecretName")?.asString
            val name = newName ?: key
            json.get("secretValue")?.asString?.let { updated["$env:$path:$name"] = it }
            if (newName != null) renamed["$env:$path:$key"] = newName
            return respond(exchange, 200, """{"secret":{"id":"s1","secretKey":"$name","environment":"$env","type":"shared"}}""")
        }
        if (request.method == "POST" && request.path == "/api/v1/projects/p1/environments") {
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            val slug = json.get("slug").asString
            if (synchronized(environments) { environments.values.any { it.first == slug } }) return respond(exchange, 400, """{"message":"Environment with slug '$slug' already exist"}""")
            createdEnvironments[slug] = json.get("name").asString
            environments["e-$slug"] = slug to json.get("name").asString
            return respond(exchange, 200, """{"message":"ok","projectId":"p1","environment":{"id":"e-$slug","name":"${json.get("name").asString}","slug":"$slug","position":3}}""")
        }
        if ((request.method == "PATCH" || request.method == "DELETE") && request.path.startsWith("/api/v1/projects/p1/environments/")) {
            val id = URLDecoder.decode(request.path.removePrefix("/api/v1/projects/p1/environments/"), StandardCharsets.UTF_8)
            val (oldSlug, oldName) = environments[id] ?: return respond(exchange, 404, """{"message":"Environment with id '$id' not found"}""")
            if (request.method == "DELETE") {
                environments.remove(id)
                deletedEnvironments += id
                return respond(exchange, 200, """{"message":"ok","projectId":"p1","environment":{"id":"$id","name":"$oldName","slug":"$oldSlug","position":1}}""")
            }
            val json = com.google.gson.JsonParser.parseString(body).asJsonObject
            val slug = json.get("slug")?.asString ?: oldSlug
            val name = json.get("name")?.asString ?: oldName
            if (synchronized(environments) { environments.any { (other, env) -> other != id && env.first == slug } }) {
                return respond(exchange, 400, """{"message":"Environment with slug '$slug' already exist"}""")
            }
            environments[id] = slug to name
            renamedEnvironments += "$id:$oldSlug->$slug:$name"
            return respond(exchange, 200, """{"message":"ok","projectId":"p1","environment":{"id":"$id","name":"$name","slug":"$slug","position":1}}""")
        }
        if (request.method == "POST" && request.path.startsWith("/api/v2/secret-rotations/") && request.path.endsWith("/rotate-secrets")) {
            if (rotateForbidden) return respond(exchange, 403, """{"message":"You are not allowed to rotate secrets"}""")
            rotations += request.path.removePrefix("/api/v2/secret-rotations/").removeSuffix("/rotate-secrets")
            return respond(exchange, 200, """{"secretRotation":{"id":"r1","name":"db-credentials","type":"postgres-credentials"}}""")
        }
        when (request.path) {
            "/api/v1/projects/p1/tags" -> when {
                tagsForbidden -> respond(exchange, 403, """{"message":"Forbidden"}""")
                legacyTagsOnly -> respond(exchange, 404, """{"message":"Route not found"}""")
                else -> respond(exchange, 200, """{"tags":[{"id":"t-backend","slug":"backend","color":null},{"id":"t-critical","slug":"critical"},{"id":"t-db","slug":"db"}]}""")
            }
            "/api/v1/workspace/p1/tags" -> respond(exchange, 200, """{"workspaceTags":[{"id":"t-backend","slug":"backend"},{"id":"t-db","slug":"db"}]}""")
            "/api/v2/secret-rotations" -> if (rotationsForbidden) {
                respond(exchange, 403, """{"message":"Forbidden"}""")
            } else {
                respond(
                    exchange, 200,
                    """{"secretRotations":[{"id":"r1","name":"db-credentials","type":"postgres-credentials","isAutoRotationEnabled":true,
                       "lastRotatedAt":"2026-11-01T10:00:00.000Z","nextRotationAt":"2026-12-01T10:00:00.000Z","rotationInterval":30}]}""",
                )
            }
            "/api/v1/projects" -> {
                val listed = synchronized(environments) { environments.entries.toList() }
                    .joinToString(",") { (id, env) -> """{"name":"${env.second}","slug":"${env.first}","id":"$id"}""" }
                respond(
                    exchange, 200,
                    """{"projects":[{"id":"p1","_id":"p1","name":"Shop","slug":"shop","type":"secret-manager","orgId":"o",
                       "environments":[$listed]}]}""",
                )
            }

            "/api/v2/folders" -> when (query["path"]) {
                "/", null -> respond(exchange, 200, """{"folders":[{"id":"f1","name":"backend"}]}""")
                "/backend" -> respond(exchange, 200, """{"folders":[{"id":"f2","name":"api"}]}""")
                else -> respond(exchange, 200, """{"folders":[]}""")
            }
            "/api/v4/secrets" -> {
                val env = query["environment"]
                val path = query["secretPath"]
                secretsGate?.invoke(request)
                val secrets = when {
                    env == "dev" && path == "/" -> """{"id":"id-DB_PASSWORD","secretKey":"DB_PASSWORD","secretValue":"dev-pass","type":"shared"},{"id":"id-API_KEY","secretKey":"API_KEY","secretValue":"dev-key","type":"shared"},{"id":"id-ConnectionStrings__Default","secretKey":"ConnectionStrings__Default","secretValue":"Server=db;Password=dev","type":"shared"}""" +
                        (if (query["recursive"] == "true") """,{"secretKey":"BACKEND_ONLY","secretValue":"b","type":"shared","secretPath":"/backend"}""" else "")
                    env == "prod" && path == "/" -> """{"secretKey":"DB_PASSWORD","secretValue":"prod-pass","type":"shared"},{"secretKey":"PROD_ONLY","secretValue":"p","type":"shared"}"""
                    env == "dev" && path == "/backend" -> """{"secretKey":"BACKEND_ONLY","secretValue":"b","type":"shared"}"""
                    // Tags, a secret a rotation writes, a reminder
                    env == "dev" && path == "/tagged" -> """{"id":"id-API_TOKEN","secretKey":"API_TOKEN","secretValue":"tok","type":"shared","tags":[{"id":"t-backend","slug":"backend","name":"backend","color":null},{"id":"t-critical","slug":"critical","name":"critical"}],"secretReminderRepeatDays":30,"secretReminderNote":"Ask the vendor","isRotatedSecret":false,"rotationId":null},""" +
                        """{"id":"id-DB_PASS","secretKey":"DB_PASS","secretValue":"rotated-pass","type":"shared","tags":[],"isRotatedSecret":true,"rotationId":"r1"},{"id":"id-PLAIN","secretKey":"PLAIN","secretValue":"p","type":"shared","tags":[],"secretReminderRepeatDays":null}"""
                    else -> return respond(exchange, 404, """{"message":"Folder not found"}""")
                }
                val extra = created.entries.filter { it.key.startsWith("$env:$path:") }
                    .joinToString("") { (k, v) -> """,{"secretKey":"${k.substringAfterLast(':')}","secretValue":"$v","type":"shared"}""" }
                val listed = com.google.gson.JsonParser.parseString("[$secrets$extra]").asJsonArray
                listed.forEach { element ->
                    val o = element.asJsonObject
                    renamed["$env:$path:${o.get("secretKey").asString}"]?.let { newName ->
                        o.addProperty("secretKey", newName)
                        o.addProperty("id", "id-$newName")
                        updated["$env:$path:$newName"]?.let { o.addProperty("secretValue", it) }
                    }
                }
                respond(exchange, 200, """{"secrets":$listed,"imports":[]}""")
            }

            else -> respond(exchange, 404, """{"message":"Not found"}""")
        }
    }

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }
}
