package cz.xprees.secrets

import com.google.gson.JsonArray
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.infisical.auth.Pkce
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * A fake self-hosted Bitwarden server (`/identity`, `/api` under one base URL, as Vaultwarden serves them) holding a real,
 * encrypted vault: one user whose keys the mock made with [BitwardenCrypto] (master key from [password], user key, RSA key
 * pair), one organization, folders, collections and items, some with their own item keys.
 *
 * Identity: prelogin, the password grant with two-step login (authenticator, email code) and new-device verification,
 * `client_credentials` with a personal API key, `authorization_code` + PKCE (SSO), refresh. API: revision date, sync, ciphers
 * read, replaced (refused when out of date) and created. Every request is recorded (without making its secrets readable:
 * bodies are kept as sent, for the tests' own assertions).
 */
class MockBitwarden(
    val email: String = "dev@example.com",
    val password: String = "correct horse battery staple",
    kdfIterations: Int = 5_000,
) : AutoCloseable {
    /** The account's PBKDF2 iterations (changed by `POST /api/accounts/kdf`). */
    @Volatile var kdfIterations: Int = kdfIterations
        private set

    data class Request(val method: String, val path: String, val query: String?, val authorization: String?, val body: String) {
        val form: Map<String, String> get() = body.split('&').filter { '=' in it }.associate {
            URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8)
        }
    }

    val requests = CopyOnWriteArrayList<Request>()
    val userId = "8a7d0c66-0000-4000-8000-000000000001"
    val orgId = "0c9d1e2f-0000-4000-8000-0000000000aa"

    val userKey: SymmetricKey = SymmetricKey.generate()
    val orgKey: SymmetricKey = SymmetricKey.generate()
    private val masterKey = BitwardenCrypto.masterKey(password.toCharArray(), email, BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, kdfIterations))
    @Volatile var masterPasswordHash = BitwardenCrypto.masterPasswordHash(masterKey, password.toCharArray())
        private set
    @Volatile var protectedUserKey = BitwardenCrypto.encrypt(userKey.bytes(), BitwardenCrypto.stretch(masterKey))
        private set

    /** The bodies of the KDF changes accepted (`POST /api/accounts/kdf`). */
    val kdfChanges = CopyOnWriteArrayList<JsonObject>()
    private val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val protectedPrivateKey = BitwardenCrypto.encrypt(rsa.private.encoded, userKey)
    private val protectedOrgKey = BitwardenCrypto.rsaEncrypt(orgKey.bytes(), rsa.public.encoded)

    val apiClientId = "user.$userId"
    val apiClientSecret = "api-secret-123"

    /** Two-step login providers the account has (0 authenticator, 1 email). */
    val twoFactor: MutableSet<Int> = ConcurrentHashMap.newKeySet()
    val totpSecret = "JBSWY3DPEHPK3PXP"
    val emailCode = "246810"

    @Volatile var emailCodesSent = 0

    /** Asks for Bitwarden's new-device verification (the code is [NEW_DEVICE_OTP]) on password sign-ins. */
    @Volatile var newDeviceVerification = false

    @Volatile var accessTokenLifetime = 3600

    @Volatile var newPrelogin = true

    /** The PBKDF2 iterations prelogin reports (the vault's keys still use [kdfIterations]): for the CLI's KDF consent. */
    @Volatile var preloginIterations = kdfIterations

    val accessTokens: MutableMap<String, Long> = ConcurrentHashMap()
    val refreshTokens: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val ssoCodes = ConcurrentHashMap<String, String>()
    val syncs = AtomicInteger()
    private val revision = AtomicLong(1_700_000_000_000)

    val folders = ConcurrentHashMap<String, JsonObject>()
    val collections = ConcurrentHashMap<String, JsonObject>()
    val ciphers: MutableMap<String, JsonObject> = java.util.Collections.synchronizedMap(LinkedHashMap())

    private val server: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
        createContext("/") { exchange -> exchange.use { handle(it) } }
        start()
    }

    val baseUrl: String get() = "http://127.0.0.1:${server.address.port}"

    // ---- Vault content ---------------------------------------------------------------------------------------------------

    private fun e(plain: String?, key: SymmetricKey) = plain?.let { BitwardenCrypto.encryptString(it, key) }

    fun addFolder(name: String, id: String = UUID.randomUUID().toString()): String {
        folders[id] = JsonObject().apply {
            addProperty("id", id)
            addProperty("name", e(name, userKey))
            addProperty("object", "folder")
        }
        bump()
        return id
    }

    fun addCollection(name: String, id: String = UUID.randomUUID().toString()): String {
        collections[id] = JsonObject().apply {
            addProperty("id", id)
            addProperty("organizationId", orgId)
            addProperty("name", e(name, orgKey))
            addProperty("object", "collectionDetails")
        }
        bump()
        return id
    }

    data class Field(val name: String, val value: String?, val type: Int = 1)

    /** Adds an item (a login unless [type] says otherwise), encrypted as Bitwarden's clients do; [itemKey] gives it its own key. */
    fun addItem(
        name: String,
        folderId: String? = null,
        collectionIds: List<String> = emptyList(),
        type: Int = 1,
        username: String? = null,
        password: String? = null,
        totp: String? = null,
        uris: List<String> = emptyList(),
        notes: String? = null,
        fields: List<Field> = emptyList(),
        itemKey: Boolean = false,
        id: String = UUID.randomUUID().toString(),
    ): String {
        val org = collectionIds.isNotEmpty()
        val outer = if (org) orgKey else userKey
        val own = if (itemKey) SymmetricKey.generate() else null
        val key = own ?: outer
        ciphers[id] = JsonObject().apply {
            addProperty("object", "cipherDetails")
            addProperty("id", id)
            addProperty("organizationId", if (org) orgId else null)
            addProperty("folderId", folderId)
            addProperty("type", type)
            addProperty("name", e(name, key))
            addProperty("notes", e(notes, key))
            addProperty("key", own?.let { BitwardenCrypto.encrypt(it.bytes(), outer) })
            addProperty("favorite", true)
            addProperty("reprompt", 0)
            addProperty("edit", true)
            addProperty("viewPassword", true)
            add("sshKey", JsonNull.INSTANCE)
            addProperty("unknownFutureField", "kept as is")
            if (type == 1) {
                add("login", JsonObject().apply {
                    addProperty("username", e(username, key))
                    addProperty("password", e(password, key))
                    addProperty("totp", e(totp, key))
                    add("uris", JsonArray().apply {
                        uris.forEach { uri ->
                            add(JsonObject().apply {
                                addProperty("uri", e(uri, key))
                                add("match", JsonNull.INSTANCE)
                                addProperty("uriChecksum", e(BitwardenCrypto.b64(BitwardenCrypto.sha256(uri.toByteArray())), key))
                            })
                        }
                    })
                    add("fido2Credentials", JsonArray())
                })
            } else {
                add("login", JsonNull.INSTANCE)
                add("secureNote", JsonObject().apply { addProperty("type", 0) })
            }
            add("fields", JsonArray().apply {
                fields.forEach { f ->
                    add(JsonObject().apply {
                        addProperty("name", e(f.name, key))
                        addProperty("value", e(f.value, key))
                        addProperty("type", f.type)
                        add("linkedId", JsonNull.INSTANCE)
                    })
                }
            })
            add("collectionIds", JsonArray().apply { collectionIds.forEach(::add) })
            add("attachments", JsonNull.INSTANCE)
            add("passwordHistory", JsonNull.INSTANCE)
            addProperty("revisionDate", now())
            addProperty("creationDate", now())
            add("deletedDate", JsonNull.INSTANCE)
        }
        bump()
        return id
    }

    /** The key [id]'s values are encrypted with. */
    fun keyOf(id: String): SymmetricKey {
        val c = ciphers.getValue(id)
        val outer = if (c.get("organizationId")?.isJsonNull == false) orgKey else userKey
        val own = c.get("key")?.takeIf { !it.isJsonNull }?.asString ?: return outer
        return SymmetricKey.of(BitwardenCrypto.decrypt(own, outer))
    }

    /** A value of item [id], decrypted: `name`, `notes`, `login.password`, `fields[2].value`, `login.uris[0].uri`… */
    fun plain(id: String, path: String): String? {
        var node: com.google.gson.JsonElement = ciphers.getValue(id)
        for (part in path.split('.')) {
            val name = part.substringBefore('[')
            node = node.asJsonObject.get(name) ?: return null
            if ('[' in part) node = node.asJsonArray[part.substringAfter('[').removeSuffix("]").toInt()]
            if (node.isJsonNull) return null
        }
        return BitwardenCrypto.decryptString(node.asString, keyOf(id))
    }

    fun fieldNames(id: String): List<String> =
        ciphers.getValue(id).getAsJsonArray("fields").map { BitwardenCrypto.decryptString(it.asJsonObject.get("name").asString, keyOf(id)) }

    fun puts(): List<Request> = requests.filter { it.method == "PUT" }

    fun tokenRequests(grant: String): List<Request> = requests.filter { it.path == "/identity/connect/token" && it.form["grant_type"] == grant }

    /** Revokes every access token (the next API call gets a 401). */
    fun revokeAccessTokens() = accessTokens.clear()

    /** What a browser does after the SSO page: redirects to the client's localhost callback with a code. */
    fun completeSso(ssoUrl: String): Int {
        val fragment = ssoUrl.substringAfter("#/sso?")
        val params = fragment.split('&').associate { URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8) }
        val code = "sso-code-" + UUID.randomUUID()
        ssoCodes[code] = params.getValue("codeChallenge")
        val redirect = params.getValue("redirectUri") + "?code=" + code + "&state=" + params.getValue("state") + "_identifier=acme"
        val connection = java.net.URI(redirect).toURL().openConnection(java.net.Proxy.NO_PROXY) as java.net.HttpURLConnection
        return connection.responseCode.also { connection.disconnect() }
    }

    private fun bump() = revision.incrementAndGet()

    private fun now() = Instant.ofEpochMilli(revision.get()).toString()

    // ---- HTTP ----------------------------------------------------------------------------------------------------------

    private fun handle(exchange: HttpExchange) {
        val body = exchange.requestBody.readBytes().toString(StandardCharsets.UTF_8)
        val path = exchange.requestURI.path
        val request = Request(exchange.requestMethod, path, exchange.requestURI.rawQuery, exchange.requestHeaders.getFirst("Authorization"), body)
        requests += request
        when {
            path.startsWith("/identity/") -> identity(exchange, request)
            path.startsWith("/api/") -> api(exchange, request)
            else -> respond(exchange, 404, "{}")
        }
    }

    private fun identity(exchange: HttpExchange, request: Request) {
        when (request.path) {
            "/identity/accounts/prelogin/password" -> if (!newPrelogin) respond(exchange, 404, "") else respond(
                exchange,
                200,
                """{"kdf":0,"kdfIterations":$preloginIterations,"kdfMemory":null,"kdfParallelism":null,"kdfSettings":{"kdfType":0,"iterations":$preloginIterations,"memory":null,"parallelism":null},"salt":null}""",
            )
            "/identity/accounts/prelogin" -> respond(exchange, 200, """{"kdf":0,"kdfIterations":$preloginIterations,"kdfMemory":null,"kdfParallelism":null}""")
            "/identity/connect/token" -> token(exchange, request)
            else -> respond(exchange, 404, "{}")
        }
    }

    private fun token(exchange: HttpExchange, request: Request) {
        val form = request.form
        if (form["deviceIdentifier"].isNullOrBlank() || form["deviceType"].isNullOrBlank() || form["deviceName"].isNullOrBlank()) {
            return respond(exchange, 400, error("invalid_request", "device parameters missing"))
        }
        when (form["grant_type"]) {
            "password" -> {
                if (form["username"] != email || form["password"] != masterPasswordHash) {
                    return respond(exchange, 400, error("invalid_grant", "Username or password is incorrect. Try again"))
                }
                if (newDeviceVerification && form["newDeviceOtp"] != NEW_DEVICE_OTP) {
                    return respond(exchange, 400, error("invalid_grant", "new device verification required"))
                }
                if (twoFactor.isNotEmpty()) {
                    val token = form["twoFactorToken"]
                    if (token == null) {
                        val providers2 = JsonObject().apply {
                            twoFactor.sorted().forEach { p ->
                                if (p == 1) add("1", JsonObject().apply { addProperty("Email", "d*@example.com") }) else add(p.toString(), JsonNull.INSTANCE)
                            }
                        }
                        val o = JsonObject().apply {
                            addProperty("error", "invalid_grant")
                            addProperty("error_description", "Two factor required.")
                            add("TwoFactorProviders", JsonArray().apply { twoFactor.sorted().forEach { add(it.toString()) } })
                            add("TwoFactorProviders2", providers2)
                        }
                        return respond(exchange, 400, o.toString())
                    }
                    val ok = when (form["twoFactorProvider"]) {
                        "0" -> 0 in twoFactor && token == BitwardenTotp.code(totpSecret)
                        "1" -> 1 in twoFactor && emailCodesSent > 0 && token == emailCode
                        else -> false
                    }
                    if (!ok) return respond(exchange, 400, error("invalid_grant", "Two-step token is invalid. Try again."))
                }
                respond(exchange, 200, success(refresh = true))
            }
            "client_credentials" -> {
                if (form["client_id"] != apiClientId || form["client_secret"] != apiClientSecret || form["scope"] != "api") {
                    return respond(exchange, 400, """{"error":"invalid_client"}""")
                }
                respond(exchange, 200, success(refresh = false))
            }
            "refresh_token" -> {
                if (form["refresh_token"] !in refreshTokens || form["client_id"] != "cli") return respond(exchange, 400, """{"error":"invalid_grant"}""")
                respond(exchange, 200, success(refresh = true))
            }
            "authorization_code" -> {
                val challenge = ssoCodes.remove(form["code"])
                val verifier = form["code_verifier"]
                if (challenge == null || verifier == null || Pkce.challengeOf(verifier) != challenge || form["redirect_uri"]?.startsWith("http://localhost:") != true) {
                    return respond(exchange, 400, """{"error":"invalid_grant"}""")
                }
                respond(exchange, 200, success(refresh = true))
            }
            else -> respond(exchange, 400, """{"error":"unsupported_grant_type"}""")
        }
    }

    private fun jwt(): String {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val header = b64.encodeToString("""{"alg":"none"}""".toByteArray())
        val payload = b64.encodeToString(
            """{"sub":"$userId","email":"$email","exp":${Instant.now().epochSecond + accessTokenLifetime},"jti":"${UUID.randomUUID()}"}""".toByteArray(),
        )
        return "$header.$payload.sig"
    }

    private fun success(refresh: Boolean): String {
        val access = jwt()
        accessTokens[access] = System.currentTimeMillis() + accessTokenLifetime * 1000L
        val refreshToken = if (refresh) "refresh-" + UUID.randomUUID() else null
        refreshToken?.let(refreshTokens::add)
        return JsonObject().apply {
            addProperty("access_token", access)
            addProperty("expires_in", accessTokenLifetime)
            addProperty("token_type", "Bearer")
            refreshToken?.let { addProperty("refresh_token", it) }
            addProperty("Key", protectedUserKey)
            addProperty("PrivateKey", protectedPrivateKey)
            addProperty("Kdf", 0)
            addProperty("KdfIterations", kdfIterations)
            add("UserDecryptionOptions", JsonObject().apply {
                addProperty("HasMasterPassword", true)
                add("MasterPasswordUnlock", JsonObject().apply {
                    add("Kdf", JsonObject().apply {
                        addProperty("KdfType", 0)
                        addProperty("Iterations", kdfIterations)
                    })
                    addProperty("MasterKeyEncryptedUserKey", protectedUserKey)
                    addProperty("Salt", email)
                })
            })
        }.toString()
    }

    private fun api(exchange: HttpExchange, request: Request) {
        if (request.path == "/api/two-factor/send-email-login") {
            val o = JsonParser.parseString(request.body).asJsonObject
            if (o.get("email")?.asString == email && o.get("masterPasswordHash")?.asString == masterPasswordHash) {
                emailCodesSent++
                return respond(exchange, 200, "")
            }
            return respond(exchange, 400, error("invalid_grant", "Username or password is incorrect"))
        }
        val token = request.authorization?.removePrefix("Bearer ")
        val expiry = token?.let { accessTokens[it] }
        if (expiry == null || expiry < System.currentTimeMillis()) return respond(exchange, 401, "")
        val path = request.path.removePrefix("/api")
        when {
            request.method == "GET" && path == "/accounts/revision-date" -> respond(exchange, 200, revision.get().toString())
            request.method == "POST" && path == "/accounts/kdf" -> changeKdf(exchange, JsonParser.parseString(request.body).asJsonObject)
            request.method == "GET" && path == "/sync" -> {
                syncs.incrementAndGet()
                val o = JsonObject().apply {
                    add("profile", JsonObject().apply {
                        addProperty("id", userId)
                        addProperty("email", email)
                        addProperty("key", protectedUserKey)
                        addProperty("privateKey", protectedPrivateKey)
                        add("organizations", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("id", orgId)
                                addProperty("name", "Acme")
                                addProperty("key", protectedOrgKey)
                            })
                        })
                    })
                    add("folders", JsonArray().apply { folders.values.forEach(::add) })
                    add("collections", JsonArray().apply { collections.values.forEach(::add) })
                    add("ciphers", JsonArray().apply { synchronized(ciphers) { ciphers.values.forEach(::add) } })
                    addProperty("object", "sync")
                }
                respond(exchange, 200, o.toString())
            }
            request.method == "GET" && path.startsWith("/ciphers/") -> {
                val c = ciphers[path.removePrefix("/ciphers/")] ?: return respond(exchange, 404, error("", "Cipher doesn't exist"))
                respond(exchange, 200, c.toString())
            }
            request.method == "PUT" && path.startsWith("/ciphers/") -> {
                val id = path.removePrefix("/ciphers/")
                val stored = ciphers[id] ?: return respond(exchange, 404, error("", "Cipher doesn't exist"))
                val o = JsonParser.parseString(request.body).asJsonObject
                if (o.get("lastKnownRevisionDate")?.asString != stored.get("revisionDate").asString) {
                    return respond(exchange, 400, """{"message":"The client copy of this cipher is out of date. Resync the client and try again.","validationErrors":null,"object":"error"}""")
                }
                if (o.get("encryptedFor")?.asString != userId) return respond(exchange, 400, """{"message":"Cipher was not encrypted for the current user"}""")
                if (o.get("organizationId")?.toString() != stored.get("organizationId")?.toString()) return respond(exchange, 400, """{"message":"Organization mismatch"}""")
                if (o.has("attachments")) return respond(exchange, 400, """{"message":"attachments must be sent as attachments2"}""")
                bump()
                val updated = o.deepCopy().apply {
                    remove("lastKnownRevisionDate")
                    remove("encryptedFor")
                    addProperty("id", id)
                    addProperty("object", "cipherDetails")
                    add("collectionIds", stored.get("collectionIds"))
                    addProperty("revisionDate", now())
                    add("attachments", JsonNull.INSTANCE)
                }
                ciphers[id] = updated
                respond(exchange, 200, updated.toString())
            }
            request.method == "POST" && (path == "/ciphers" || path == "/ciphers/create") -> {
                val o = JsonParser.parseString(request.body).asJsonObject
                val cipher = if (path == "/ciphers/create") o.getAsJsonObject("cipher") else o
                if (cipher.get("encryptedFor")?.asString != userId) return respond(exchange, 400, """{"message":"Cipher was not encrypted for the current user"}""")
                val collectionIds = if (path == "/ciphers/create") o.getAsJsonArray("collectionIds") else JsonArray()
                if (cipher.get("organizationId")?.isJsonNull == false && collectionIds.isEmpty) return respond(exchange, 400, """{"message":"You must select at least one collection."}""")
                bump()
                val id = UUID.randomUUID().toString()
                ciphers[id] = cipher.deepCopy().apply {
                    remove("encryptedFor")
                    addProperty("id", id)
                    add("collectionIds", collectionIds)
                    addProperty("revisionDate", now())
                    add("deletedDate", JsonNull.INSTANCE)
                    addProperty("viewPassword", true)
                }
                respond(exchange, 200, ciphers.getValue(id).toString())
            }
            else -> respond(exchange, 404, error("", "Not found"))
        }
    }

    /**
     * `POST /api/accounts/kdf` as Vaultwarden checks it (`post_kdf`): the current master password hash, the same KDF and the
     * account's salt in both parts, at least 100,000 PBKDF2 iterations. Then the new hash and wrapped key replace the old ones
     * and every session ends (Vaultwarden resets the security stamp).
     */
    private fun changeKdf(exchange: HttpExchange, o: JsonObject) {
        val auth = o.getAsJsonObject("authenticationData")
        val unlock = o.getAsJsonObject("unlockData")
        if (o.get("masterPasswordHash")?.asString != masterPasswordHash) return respond(exchange, 400, """{"message":"Invalid password"}""")
        if (auth == null || unlock == null || auth.get("kdf") != unlock.get("kdf")) return respond(exchange, 400, """{"message":"KDF settings must be equal for authentication and unlock"}""")
        val salt = email.trim().lowercase()
        if (auth.get("salt")?.asString != salt || unlock.get("salt")?.asString != salt) return respond(exchange, 400, """{"message":"Invalid master password salt"}""")
        val kdf = unlock.getAsJsonObject("kdf")
        val iterations = kdf.get("iterations").asInt
        if (kdf.get("kdfType").asInt != 0 || iterations < 100_000) return respond(exchange, 400, """{"message":"PBKDF2 KDF iterations must be at least 100000."}""")
        kdfChanges += o
        masterPasswordHash = auth.get("masterPasswordAuthenticationHash").asString
        protectedUserKey = unlock.get("masterKeyWrappedUserKey").asString
        kdfIterations = iterations
        preloginIterations = iterations
        accessTokens.clear()
        refreshTokens.clear()
        respond(exchange, 200, "")
    }

    private fun error(error: String, message: String) =
        JsonObject().apply {
            addProperty("error", error)
            addProperty("error_description", message)
            add("ErrorModel", JsonObject().apply {
                addProperty("Message", message)
                addProperty("Object", "error")
            })
        }.toString()

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
        if (bytes.isNotEmpty()) exchange.responseBody.use { it.write(bytes) }
    }

    override fun close() = server.stop(0)

    companion object {
        const val NEW_DEVICE_OTP = "999999"
    }
}
