package cz.xprees.secrets.cloudflare

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind

/**
 * The Cloudflare API v4 calls the plugin uses. Every call takes the API token explicitly; nothing here stores it. **No call
 * returns a secret value**: Cloudflare never sends one back (values are write-only), so values only ever travel in request
 * bodies of [createStoreSecrets], [editStoreSecret], [putWorkerSecret] and [bulkWorkerSecrets].
 *
 * Endpoints and shapes as in Cloudflare's API reference (`developers.cloudflare.com/api/resources/secrets_store/`,
 * `…/api/resources/workers/subresources/scripts/subresources/secrets/`), checked against the official TypeScript SDK generated
 * from Cloudflare's OpenAPI spec (`cloudflare` 7.5.0 on npm); see `docs/DESIGN.md` ("Eighth provider: Cloudflare").
 */
class CloudflareApi(val http: CloudflareHttp) {

    /** What `GET /user/tokens/verify` (or `/accounts/{id}/tokens/verify`) says about a token. */
    data class TokenInfo(val id: String, val status: String, val expiresOn: String?)

    data class Account(val id: String, val name: String)

    data class Store(val id: String, val name: String, val created: String?, val modified: String?)

    /** A Secrets Store secret as listed: never a value (Cloudflare doesn't return one). [scopes] null: the store's scopes. */
    data class StoreSecret(
        val id: String,
        val name: String,
        val comment: String,
        val scopes: List<String>?,
        val status: String?,
        val created: String?,
        val modified: String?,
    )

    data class Script(val name: String, val modified: String?)

    /** A Worker's secret binding as listed: its name and type (`secret_text`, `secret_key`), never its value. */
    data class WorkerSecret(val name: String, val type: String)

    // ---- Token and accounts --------------------------------------------------------------------------------------------

    /** Checks a user-owned API token; an account-owned token is checked with [verifyAccountToken]. */
    fun verifyToken(token: String): TokenInfo = tokenInfo(http.call("GET", "/user/tokens/verify", token, "Checking the Cloudflare API token"))

    /** Checks an account-owned API token of [accountId]. */
    fun verifyAccountToken(token: String, accountId: String): TokenInfo =
        tokenInfo(http.call("GET", "/accounts/${CloudflareHttp.segment(accountId)}/tokens/verify", token, "Checking the Cloudflare API token"))

    private fun tokenInfo(result: JsonElement): TokenInfo {
        val o = result.takeIf { it.isJsonObject }?.asJsonObject ?: throw SecretProviderException(Kind.SERVER, "Cloudflare's token check sent no result")
        return TokenInfo(o.str("id").orEmpty(), o.str("status").orEmpty(), o.str("expires_on"))
    }

    fun accounts(token: String): List<Account> = http.pages("/accounts", token, "Listing Cloudflare accounts").mapNotNull { o ->
        val id = o.str("id") ?: return@mapNotNull null
        Account(id, o.str("name") ?: id)
    }

    // ---- Secrets Store -------------------------------------------------------------------------------------------------

    fun stores(token: String, accountId: String): List<Store> =
        http.pages("${accountPath(accountId)}/secrets_store/stores", token, "Listing the Secrets Stores").mapNotNull { o ->
            val id = o.str("id") ?: return@mapNotNull null
            Store(id, o.str("name") ?: id, o.str("created"), o.str("modified"))
        }

    fun storeSecrets(token: String, accountId: String, storeId: String): List<StoreSecret> =
        http.pages(storePath(accountId, storeId) + "/secrets", token, "Listing the secrets of the Secrets Store").mapNotNull(::storeSecret)

    /** A secret to create in a Secrets Store: [scopes] null inherits the store's scopes. [toString] never shows the value. */
    class NewStoreSecret(val name: String, val value: String, val comment: String, val scopes: List<String>?) {
        override fun toString() = "NewStoreSecret($name)"
    }

    /** Creates one secret (the endpoint takes a list); [scopes] null inherits the store's scopes. */
    fun createStoreSecret(token: String, accountId: String, storeId: String, name: String, value: String, comment: String, scopes: List<String>?): StoreSecret? =
        createStoreSecrets(token, accountId, storeId, listOf(NewStoreSecret(name, value, comment, scopes))).firstOrNull()

    /** Creates [secrets] in one request (`POST …/secrets` takes a list); returns what Cloudflare says it created. */
    fun createStoreSecrets(token: String, accountId: String, storeId: String, secrets: List<NewStoreSecret>): List<StoreSecret> {
        val body = JsonArray().apply {
            secrets.forEach { secret ->
                add(JsonObject().apply {
                    addProperty("name", secret.name)
                    addProperty("value", secret.value)
                    if (secret.comment.isNotEmpty()) addProperty("comment", secret.comment)
                    secret.scopes?.let { add("scopes", it.toJsonArray()) }
                })
            }
        }
        val what = secrets.singleOrNull()?.let { "Creating ${it.name} in the Secrets Store" } ?: "Creating ${secrets.size} secrets in the Secrets Store"
        val result = http.call("POST", storePath(accountId, storeId) + "/secrets", token, what, json = body.toString(), redact = secrets.map { it.value })
        val items = result.takeIf { it.isJsonArray }?.asJsonArray?.toList() ?: listOf(result)
        return items.mapNotNull { e -> e.takeIf { it.isJsonObject }?.asJsonObject?.let(::storeSecret) }
    }

    /**
     * Changes a secret: its [value] when given, its [comment] when given, its scopes when [setScopes] (with [scopes] null:
     * inherit the store's again).
     */
    fun editStoreSecret(
        token: String,
        accountId: String,
        storeId: String,
        secretId: String,
        name: String,
        value: String? = null,
        comment: String? = null,
        setScopes: Boolean = false,
        scopes: List<String>? = null,
    ) {
        val body = JsonObject().apply {
            value?.let { addProperty("value", it) }
            comment?.let { addProperty("comment", it) }
            if (setScopes) add("scopes", scopes?.toJsonArray() ?: JsonNull.INSTANCE)
        }
        http.call("PATCH", storePath(accountId, storeId) + "/secrets/${CloudflareHttp.segment(secretId)}", token, "Changing $name in the Secrets Store", json = body.toString(), redact = listOfNotNull(value))
    }

    /** Duplicates a secret under [newName], keeping its value (what a rename is built from: Cloudflare has no rename). */
    fun duplicateStoreSecret(token: String, accountId: String, storeId: String, secretId: String, newName: String, comment: String, scopes: List<String>?): StoreSecret? {
        val body = JsonObject().apply {
            addProperty("name", newName)
            addProperty("comment", comment)
            scopes?.let { add("scopes", it.toJsonArray()) }
        }
        val result = http.call("POST", storePath(accountId, storeId) + "/secrets/${CloudflareHttp.segment(secretId)}/duplicate", token, "Copying the secret to $newName", json = body.toString())
        return result.takeIf { it.isJsonObject }?.asJsonObject?.let(::storeSecret)
    }

    fun deleteStoreSecret(token: String, accountId: String, storeId: String, secretId: String, name: String) {
        http.call("DELETE", storePath(accountId, storeId) + "/secrets/${CloudflareHttp.segment(secretId)}", token, "Deleting $name from the Secrets Store")
    }

    // ---- Workers -------------------------------------------------------------------------------------------------------

    /** The account's Worker scripts (one page: the endpoint isn't paginated). */
    fun scripts(token: String, accountId: String): List<Script> {
        val result = http.call("GET", "${accountPath(accountId)}/workers/scripts", token, "Listing the Workers")
        return result.takeIf { it.isJsonArray }?.asJsonArray.orEmpty().mapNotNull { e ->
            val o = e.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
            Script(o.str("id") ?: return@mapNotNull null, o.str("modified_on"))
        }
    }

    fun workerSecrets(token: String, accountId: String, script: String): List<WorkerSecret> {
        val result = http.call("GET", scriptPath(accountId, script) + "/secrets", token, "Listing the secrets of Worker $script")
        return result.takeIf { it.isJsonArray }?.asJsonArray.orEmpty().mapNotNull { e ->
            val o = e.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
            WorkerSecret(o.str("name") ?: return@mapNotNull null, o.str("type") ?: "secret_text")
        }
    }

    /** Creates or replaces a Worker's text secret (Cloudflare deploys a new version of the Worker with it). */
    fun putWorkerSecret(token: String, accountId: String, script: String, name: String, value: String) {
        val body = JsonObject().apply {
            addProperty("name", name)
            addProperty("text", value)
            addProperty("type", "secret_text")
        }
        http.call("PUT", scriptPath(accountId, script) + "/secrets", token, "Saving $name in Worker $script", json = body.toString(), redact = listOf(value))
    }

    /**
     * Sets and removes several of a Worker's secrets in one request (`PATCH …/secrets-bulk`, a JSON merge patch: [puts] name ->
     * value become text secrets, [deletes] are removed, the rest stays), so Cloudflare deploys **one** new version of the Worker
     * for all of them. At most [BULK_LIMIT] operations per request.
     */
    fun bulkWorkerSecrets(token: String, accountId: String, script: String, puts: Map<String, String>, deletes: Collection<String> = emptyList()) {
        require(puts.size + deletes.size <= BULK_LIMIT) { "At most $BULK_LIMIT secrets per request" }
        val secrets = JsonObject().apply {
            puts.forEach { (name, value) ->
                add(name, JsonObject().apply {
                    addProperty("name", name)
                    addProperty("text", value)
                    addProperty("type", "secret_text")
                })
            }
            deletes.forEach { add(it, JsonNull.INSTANCE) }
        }
        val body = JsonObject().apply { add("secrets", secrets) }
        http.call(
            "PATCH",
            scriptPath(accountId, script) + "/secrets-bulk",
            token,
            "Saving ${puts.size + deletes.size} secrets in Worker $script",
            json = body.toString(),
            redact = puts.values,
        )
    }

    /** Removes a Worker's secret (Cloudflare deploys a new version of the Worker without it). */
    fun deleteWorkerSecret(token: String, accountId: String, script: String, name: String) {
        val encoded = CloudflareHttp.segment(name)
        // The name is a path segment: Cloudflare is told when it had to be encoded
        val query = if (encoded != name) mapOf("url_encoded" to "true") else emptyMap()
        http.call("DELETE", scriptPath(accountId, script) + "/secrets/$encoded", token, "Deleting $name from Worker $script", query = query)
    }

    // ---- Helpers -------------------------------------------------------------------------------------------------------

    private fun storeSecret(o: JsonObject): StoreSecret? {
        val id = o.str("id") ?: return null
        val scopes = o.get("scopes")?.takeIf { it.isJsonArray }?.asJsonArray?.mapNotNull { it.takeIf { s -> s.isJsonPrimitive }?.asString }
        return StoreSecret(id, o.str("name") ?: id, o.str("comment").orEmpty(), scopes, o.str("status"), o.str("created"), o.str("modified"))
    }

    companion object {
        /** The services a Secrets Store secret can be scoped to (Cloudflare's list). */
        val SCOPES = listOf("workers", "ai_gateway", "dex", "access", "containers", "websearch")

        /** The most operations one `secrets-bulk` request takes (Cloudflare's limit). */
        const val BULK_LIMIT = 100

        fun accountPath(accountId: String) = "/accounts/${CloudflareHttp.segment(accountId)}"

        fun storePath(accountId: String, storeId: String) = "${accountPath(accountId)}/secrets_store/stores/${CloudflareHttp.segment(storeId)}"

        fun scriptPath(accountId: String, script: String) = "${accountPath(accountId)}/workers/scripts/${CloudflareHttp.segment(script)}"

        private fun JsonObject.str(name: String): String? = get(name)?.takeIf { it.isJsonPrimitive }?.asString

        private fun List<String>.toJsonArray() = JsonArray().also { array -> forEach(array::add) }

        private fun JsonArray?.orEmpty(): JsonArray = this ?: JsonArray()
    }
}
