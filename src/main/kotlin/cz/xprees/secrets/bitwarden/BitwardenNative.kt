package cz.xprees.secrets.bitwarden

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.openapi.diagnostic.logger
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.Jwt
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.ci
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.int
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.objOrNull
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.str
import cz.xprees.secrets.infisical.auth.LoopbackServer
import cz.xprees.secrets.infisical.auth.Pkce
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap

/**
 * The native client of the Bitwarden API (the official cloud, a self-hosted Bitwarden server or Vaultwarden): signs in, unlocks
 * the vault with the master password, syncs and decrypts it, and saves items, with the cryptography of [BitwardenCrypto].
 *
 * ### Session
 * After signing in, the master key is derived from the master password, decrypts the account's user key and is wiped, with the
 * password. The access and refresh tokens, the user ID and the email are stored as the connection's session in the IDE's
 * password storage ([CredentialVault.SLOT_SESSION]). Where the decrypted user key (64 bytes) is kept depends on the connection's
 * *Lock the vault* option ([BitwardenAuthMethods.OPTION_LOCK], [BitwardenVaultLock]):
 * - `never` (the default): in the session too ([EXTRA_USER_KEY]), like Bitwarden's own "stay unlocked" setting, so restarting
 *   the IDE doesn't ask again.
 * - `restart` or a number of idle minutes: in memory only ([BitwardenVaultLock.keep]), never in the password storage, and
 *   wiped when the IDE closes or, with minutes, once the vault was not used for that long (the decrypted vault in memory is
 *   forgotten with it). A session stored with the key (by an earlier version, or before the option was set) is rewritten
 *   without it the next time it is read; the key it held stays in memory until the lock applies.
 *
 * Locked (the tokens stored, no key in memory), reads fail with [Kind.AUTH_REQUIRED] ("… is locked; sign in to unlock it") and
 * [signIn] only unlocks: it asks for the master password, derives the master key with the account's KDF (prelogin), decrypts
 * the account's wrapped user key from the sync profile and keeps it in memory; no two-step login and no new token. When the
 * stored tokens no longer work, it signs in fully. Signing out removes the session and wipes the key in memory. Nothing of it
 * goes to settings, logs or exception messages.
 *
 * ### Sign-in methods
 * - **Email and master password**: the password grant (`client_id=cli`), with two-step login by authenticator app or email code
 *   and Bitwarden's new-device verification; codes are asked for and never stored.
 * - **Personal API key**: `client_credentials` with the account's `user.…` client ID and secret (stored as secret options),
 *   then the master password unlocks. No refresh token is issued: an expired token is renewed with the stored key.
 * - **Single sign-on**: the authorization code flow with PKCE through the system browser (the web vault's SSO page, a redirect
 *   to `http://localhost:8065…8070`), then the master password unlocks.
 */
class BitwardenNative(private val connection: SecretConnection) : BitwardenBackend {
    private val urls = BitwardenUrls.of(connection.baseUrl)
    private val api = BitwardenApi(urls, BitwardenApi.deviceId(connection.id))
    private val method = connection.authMethodId
    private val lockPolicy = BitwardenVaultLock.policy(connection)

    override val webVaultUrl: String get() = urls.webVault

    /**
     * The session read from the password storage, with the decrypted user key, or none ([userKey] null) while the vault is
     * locked ([BitwardenVaultLock]); [tokens] never hold the key ([store] adds it when it is stored). [toString] hides both.
     */
    private inner class Session(val tokens: TokenSet, val userKey: SymmetricKey?, val userId: String, val email: String) {
        /** The user key; fails as locked when there is none. */
        val key: SymmetricKey get() = userKey ?: throw locked()

        override fun toString() = "Session(${tokens}, unlocked=${userKey != null})"
    }

    private var cached: Session? = null

    // ---- Sign-in -------------------------------------------------------------------------------------------------------

    override fun signIn(interaction: SignInInteraction): String {
        // A locked vault whose tokens still work only needs the master password
        unlockStored(interaction)?.let { return it }
        val session = when (method) {
            BitwardenAuthMethods.PASSWORD -> passwordLogin(interaction)
            BitwardenAuthMethods.API_KEY -> apiKeyLogin(interaction)
            BitwardenAuthMethods.SSO -> ssoLogin(interaction)
            else -> throw SecretProviderException(Kind.CONFIGURATION, "Unknown sign-in method '$method'")
        }
        store(session)
        forgetMemory(connection.id)
        // Never changes the KDF itself: a weak one is only pointed out, with an offer to upgrade (BitwardenKdfUpgrade)
        BitwardenKdfUpgrade.check(connection, session.email, afterSignIn = true) { api.prelogin(session.email) }
        return session.email
    }

    /**
     * Raises the account's PBKDF2 iterations to [BitwardenCrypto.Kdf.RECOMMENDED_PBKDF2_ITERATIONS], as the web vault's
     * *Encryption key settings* do, after the user agreed ([SignInInteraction.confirm]) and entered the master password:
     *
     * 1. The master key from the password and the account's current KDF must unlock the account's wrapped user key as it is
     *    now (the sync profile's `key`) to exactly the session's user key; otherwise nothing is sent ("wrong password").
     * 2. The new master key (600,000 rounds) wraps that SAME user key; the new wrapped key is decrypted again locally and must
     *    give the same 64 bytes before anything is sent, so the user key can't be lost.
     * 3. `POST /api/accounts/kdf` with the current master password hash, the new authentication hash, the new wrapped key and
     *    the KDF settings, as both the official server (`ChangeKdfRequestModel`) and Vaultwarden (`ChangeKdfData`) take it.
     *    The server then signs every device out, this session too.
     * 4. Signs in again by the connection's method, with the password already given (a two-step code or the SSO browser
     *    step may be asked for again), and stores the new session.
     *
     * The password and every derived key are wiped. Returns the account.
     */
    fun upgradeKdf(interaction: SignInInteraction): String {
        val current = session()
        val email = current.email
        val kdf = api.prelogin(email).validate()
        if (!kdf.isWeak) throw SecretProviderException(Kind.CONFIGURATION, "The account already uses strong password hashing; nothing to upgrade")
        val target = BitwardenCrypto.Kdf(BitwardenCrypto.KdfType.PBKDF2, BitwardenCrypto.Kdf.RECOMMENDED_PBKDF2_ITERATIONS)
        val agreed = interaction.confirm(
            SecretsBundle.message("bitwarden.kdf.upgrade.title"),
            SecretsBundle.message("bitwarden.kdf.upgrade.message", email, kdf.iterations),
            SecretsBundle.message("bitwarden.kdf.upgrade.ok"),
        )
        if (!agreed) throw SecretProviderException(Kind.CANCELLED, "The password hashing upgrade was cancelled; nothing was changed")
        val password = askMasterPassword(interaction, email, retry = false)
        try {
            interaction.status("Checking the master password…")
            val wrappedNow = authorized { api.get("/sync?excludeDomains=true", it, "Reading the account's key").obj("Sync") }
                .objOrNull("profile")?.str("key") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's sync has no account key")
            var oldKey: ByteArray? = null
            var newKey: ByteArray? = null
            try {
                oldKey = BitwardenCrypto.masterKey(password, email, kdf)
                val unlocked = try {
                    BitwardenCrypto.decryptUserKey(wrappedNow, oldKey)
                } catch (e: SecretProviderException) {
                    throw SecretProviderException(Kind.AUTH_REQUIRED, "The master password is wrong; nothing was changed", e)
                }
                val same = sameKey(unlocked, current.key)
                unlocked.wipe()
                if (!same) throw SecretProviderException(Kind.AUTH_REQUIRED, "The account's key changed since this connection signed in; sign in again first. Nothing was changed")
                val oldHash = BitwardenCrypto.masterPasswordHash(oldKey, password)
                interaction.status("Deriving the new master key (600,000 rounds)…")
                newKey = BitwardenCrypto.masterKey(password, email, target)
                val newHash = BitwardenCrypto.masterPasswordHash(newKey, password)
                val stretched = BitwardenCrypto.stretch(newKey)
                val userKeyBytes = current.key.bytes()
                val wrapped = try {
                    BitwardenCrypto.encrypt(userKeyBytes, stretched)
                } finally {
                    userKeyBytes.fill(0)
                    stretched.wipe()
                }
                // Never lose the user key: the new wrapped key must give back exactly the same key before it is sent
                val check = BitwardenCrypto.decryptUserKey(wrapped, newKey)
                val verified = sameKey(check, current.key)
                check.wipe()
                if (!verified) throw SecretProviderException(Kind.SERVER, "The re-encrypted vault key didn't verify; nothing was changed")
                val salt = email.trim().lowercase()
                fun kdfJson() = JsonObject().apply {
                    addProperty("kdfType", target.type.id)
                    addProperty("iterations", target.iterations)
                    add("memory", JsonNull.INSTANCE)
                    add("parallelism", JsonNull.INSTANCE)
                }
                val body = JsonObject().apply {
                    addProperty("masterPasswordHash", oldHash)
                    add("authenticationData", JsonObject().apply {
                        add("kdf", kdfJson())
                        addProperty("masterPasswordAuthenticationHash", newHash)
                        addProperty("salt", salt)
                    })
                    add("unlockData", JsonObject().apply {
                        add("kdf", kdfJson())
                        addProperty("masterKeyWrappedUserKey", wrapped)
                        addProperty("salt", salt)
                    })
                }
                interaction.status("Upgrading the account's password hashing…")
                authorized { api.post("/accounts/kdf", it, body, "Upgrading the password hashing") }
            } finally {
                BitwardenCrypto.wipe(oldKey, newKey)
            }
            // Every session of the account ended: sign in again, with the password just given
            CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
            cached = null
            forgetMemory(connection.id)
            interaction.status("Signing in again…")
            return signIn(GivenPassword(interaction, password))
        } finally {
            password.fill('\u0000')
        }
    }

    /** Whether two keys are the same 64 bytes (compared in constant time; the copies are wiped). */
    private fun sameKey(a: SymmetricKey, b: SymmetricKey): Boolean {
        val x = a.bytes()
        val y = b.bytes()
        return try {
            java.security.MessageDigest.isEqual(x, y)
        } finally {
            x.fill(0)
            y.fill(0)
        }
    }

    /** [delegate], except that the first master password prompt is answered with a copy of [password] (wiped by its caller). */
    private class GivenPassword(private val delegate: SignInInteraction, private val password: CharArray) : SignInInteraction by delegate {
        private var used = false

        override fun askPassword(title: String, prompt: String): CharArray? {
            if (used) return delegate.askPassword(title, prompt)
            used = true
            return password.copyOf()
        }
    }

    override fun signOut() {
        // Bitwarden has no endpoint that revokes a CLI's refresh token; forgetting the session (and the user key) locks it here
        CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
        cached = null
        BitwardenVaultLock.lock(connection.id)
        forgetMemory(connection.id)
        BitwardenKdfUpgrade.forget(connection.id)
    }

    override fun hasCredentials(): Boolean = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION) != null

    private fun email(): String = connection.option(BitwardenAuthMethods.OPTION_EMAIL)?.trim()
        ?: throw SecretProviderException(Kind.CONFIGURATION, "Enter the account's email address in the connection's settings")

    /** Email and master password: the hash is the password the grant sends; the master key then decrypts the user key. */
    private fun passwordLogin(interaction: SignInInteraction): Session {
        val email = email()
        interaction.status("Reading the account's key derivation settings…")
        val kdf = api.prelogin(email).validate()
        val password = askMasterPassword(interaction, email, retry = false)
        val masterKey: ByteArray
        val hash: String
        try {
            interaction.status("Deriving the master key…")
            masterKey = BitwardenCrypto.masterKey(password, email, kdf)
            hash = BitwardenCrypto.masterPasswordHash(masterKey, password)
        } finally {
            password.fill('\u0000')
        }
        try {
            val form = mapOf(
                "grant_type" to "password",
                "username" to email,
                "password" to hash,
                "scope" to "api offline_access",
                "client_id" to BitwardenApi.CLIENT_ID,
            )
            interaction.status("Signing in to Bitwarden…")
            val response = token(form, interaction, email, hash)
            val protected = protectedUserKey(response)
            return session(response, BitwardenCrypto.decryptUserKey(protected, masterKey), email)
        } finally {
            BitwardenCrypto.wipe(masterKey)
        }
    }

    /** Personal API key: no two-step login (the key replaces it); the master password only unlocks. */
    private fun apiKeyLogin(interaction: SignInInteraction): Session {
        interaction.status("Signing in to Bitwarden with the API key…")
        val response = token(apiKeyForm(), interaction, null, null)
        return unlock(response, interaction)
    }

    private fun apiKeyForm(): Map<String, String> {
        fun secret(key: String, label: String) = CredentialVault.get(connection.id, CredentialVault.secretOptionSlot(key))?.trim()
            ?: throw SecretProviderException(Kind.CONFIGURATION, "Enter the API key's $label in the connection's settings")
        val clientId = secret(BitwardenAuthMethods.OPTION_CLIENT_ID, "client_id")
        if (!clientId.startsWith("user.")) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "The client_id must be a personal API key (user.…, from Account settings › Security › Keys); organization keys can't decrypt a vault",
            )
        }
        return mapOf(
            "grant_type" to "client_credentials",
            "client_id" to clientId,
            "client_secret" to secret(BitwardenAuthMethods.OPTION_CLIENT_SECRET, "client_secret"),
            "scope" to "api",
        )
    }

    /** Single sign-on through the system browser (authorization code + PKCE), then the master password unlocks. */
    private fun ssoLogin(interaction: SignInInteraction): Session {
        val pkce = Pkce.generate()
        val state = Pkce.randomToken()
        val code = CompletableFuture<String>()
        val (server, port) = listen { exchange ->
            val params = LoopbackServer.queryParameters(exchange)
            // The web vault may append "_identifier=<org>" to the state it was given
            val received = params["state"]?.substringBefore("_identifier=")
            when {
                exchange.requestMethod != "GET" || params["code"] == null || received == null -> LoopbackServer.respond(exchange, 404)
                !LoopbackServer.constantTimeEquals(received, state) ->
                    LoopbackServer.respond(exchange, 400, page("This sign-in link is not valid any more. Start the sign-in again from the IDE."), HTML)
                else -> {
                    code.complete(params.getValue("code"))
                    LoopbackServer.respond(exchange, 200, page("Signed in. You can close this tab and return to the IDE to unlock the vault."), HTML)
                }
            }
        }
        val redirect = "http://localhost:$port"
        val authCode = server.use {
            val url = "${urls.webVault}/#/sso?clientId=${BitwardenApi.CLIENT_ID}&redirectUri=${enc(redirect)}&state=${enc(state)}" +
                "&codeChallenge=${enc(pkce.challenge)}" +
                connection.option(BitwardenAuthMethods.OPTION_SSO_IDENTIFIER)?.let { "&identifier=${enc(it.trim())}" }.orEmpty()
            interaction.status("Waiting for the single sign-on in the browser…")
            interaction.openBrowser(url)
            LoopbackServer.await(code, interaction)
        }
        val form = mapOf(
            "grant_type" to "authorization_code",
            "code" to authCode,
            "code_verifier" to pkce.verifier,
            "redirect_uri" to redirect,
            "scope" to "api offline_access",
            "client_id" to BitwardenApi.CLIENT_ID,
        )
        interaction.status("Signing in to Bitwarden…")
        return unlock(token(form, interaction, null, null), interaction)
    }

    /** Binds the SSO callback to the first free port of 8065–8070, the ports Bitwarden's servers allow for the `cli` client. */
    private fun listen(handler: (com.sun.net.httpserver.HttpExchange) -> Unit): Pair<LoopbackServer, Int> {
        var last: SecretProviderException? = null
        for (port in SSO_PORTS) {
            try {
                return LoopbackServer.start(port, handler) to port
            } catch (e: SecretProviderException) {
                last = e
            }
        }
        throw SecretProviderException(Kind.CONFIGURATION, "Ports ${SSO_PORTS.first}–${SSO_PORTS.last} are all in use; single sign-on needs one of them free", last)
    }

    /**
     * Unlocks after an API key or SSO sign-in: asks for the master password, derives the master key with the account's KDF (from
     * the token response, else prelogin) and decrypts the user key ([unlockKey]).
     */
    private fun unlock(response: JsonObject, interaction: SignInInteraction): Session {
        val access = response.str("access_token") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden sent no access token")
        val email = Jwt.stringClaim(access, "email") ?: connection.option(BitwardenAuthMethods.OPTION_EMAIL)
            ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's token names no account email (needed to derive the master key)")
        val protected = protectedUserKey(response)
        val unlockData = response.objOrNull("UserDecryptionOptions")?.objOrNull("MasterPasswordUnlock")
        val salt = unlockData?.str("Salt")?.takeIf { it.isNotBlank() } ?: email
        val kdf = (kdfOf(unlockData?.objOrNull("Kdf")) ?: kdfOf(response) ?: api.prelogin(email)).validate()
        return session(response, unlockKey(protected, salt, email, kdf, interaction), email)
    }

    /**
     * The user key [protected] by the master key: asks for the master password, derives the master key from it, [salt] and [kdf]
     * and decrypts (the MAC check verifies the password). A wrong password is asked for again, three times at most. The password
     * and the master key are wiped.
     */
    private fun unlockKey(protected: String, salt: String, email: String, kdf: BitwardenCrypto.Kdf, interaction: SignInInteraction): SymmetricKey {
        repeat(MAX_PASSWORD_ATTEMPTS) { attempt ->
            val password = askMasterPassword(interaction, email, retry = attempt > 0)
            val masterKey = try {
                interaction.status("Deriving the master key…")
                BitwardenCrypto.masterKey(password, salt, kdf)
            } finally {
                password.fill('\u0000')
            }
            try {
                return BitwardenCrypto.decryptUserKey(protected, masterKey)
            } catch (e: SecretProviderException) {
                if (e.kind != Kind.AUTH_REQUIRED || attempt == MAX_PASSWORD_ATTEMPTS - 1) throw e
            } finally {
                BitwardenCrypto.wipe(masterKey)
            }
        }
        throw SecretProviderException(Kind.AUTH_REQUIRED, "The master password is wrong")
    }

    /**
     * Unlocks a locked vault ([BitwardenVaultLock]) with the stored session: the account's wrapped user key from the sync
     * profile, the KDF from prelogin, and the master password ([unlockKey]); then keeps the key ([store]). No two-step login and
     * no new sign-in. Returns the account, or null when there is nothing to unlock (no session, or it is unlocked) or the stored
     * tokens no longer work, so the caller signs in fully.
     */
    private fun unlockStored(interaction: SignInInteraction): String? {
        fun <T> unlessSignedOut(call: () -> T): T? = try {
            call()
        } catch (e: SecretProviderException) {
            if (e.kind == Kind.AUTH_REQUIRED) null else throw e
        }
        val stored = unlessSignedOut { session(needKey = false) } ?: return null
        if (stored.userKey != null) return null
        interaction.status("Reading the account's key…")
        val sync = unlessSignedOut { authorized(needKey = false) { api.get("/sync?excludeDomains=true", it, "Reading the account's key").obj("Sync") } } ?: return null
        val profile = sync.objOrNull("profile") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's sync has no profile")
        // Tokens of another account than the stored session's: sign in fully
        if (profile.str("id")?.let { !it.equals(stored.userId, ignoreCase = true) } == true) return null
        val protected = protectedUserKey(JsonObject().apply { profile.str("key")?.let { addProperty("Key", it) } })
        interaction.status("Reading the account's key derivation settings…")
        val kdf = api.prelogin(stored.email).validate()
        val key = unlockKey(protected, stored.email, stored.email, kdf, interaction)
        // The tokens as they are now (reading the profile may have renewed them)
        val latest = cached ?: stored
        store(Session(latest.tokens, key, latest.userId, latest.email))
        forgetMemory(connection.id)
        return latest.email
    }

    private fun askMasterPassword(interaction: SignInInteraction, email: String, retry: Boolean): CharArray {
        val prompt = (if (retry) "The master password was wrong. " else "") +
            "Master password for $email (used once to unlock the vault, never stored):"
        val password = interaction.askPassword("Unlock Bitwarden", prompt)
            ?: throw SecretProviderException(Kind.CANCELLED, "Unlocking the Bitwarden vault needs the master password")
        if (password.isEmpty()) throw SecretProviderException(Kind.CANCELLED, "No master password entered")
        return password
    }

    /** The user key protected by the master key; refuses accounts that have no master password (trusted devices, Key Connector). */
    private fun protectedUserKey(response: JsonObject): String {
        val options = response.objOrNull("UserDecryptionOptions")
        val protected = options?.objOrNull("MasterPasswordUnlock")?.str("MasterKeyEncryptedUserKey") ?: response.str("Key")
        if (protected.isNullOrBlank() || options?.ci("HasMasterPassword")?.takeIf { it.isJsonPrimitive }?.asBoolean == false) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "This Bitwarden account has no master password (trusted-device or Key Connector unlock), which EnvBridge can't unlock; use the Bitwarden CLI method",
            )
        }
        return protected
    }

    private fun kdfOf(o: JsonObject?): BitwardenCrypto.Kdf? {
        o ?: return null
        val type = o.int("KdfType") ?: o.int("Kdf") ?: return null
        val iterations = o.int("Iterations") ?: o.int("KdfIterations") ?: return null
        return BitwardenCrypto.Kdf.of(type, iterations, o.int("Memory") ?: o.int("KdfMemory"), o.int("Parallelism") ?: o.int("KdfParallelism"))
    }

    private fun session(response: JsonObject, userKey: SymmetricKey, email: String): Session {
        val access = response.str("access_token") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden sent no access token")
        val userId = Jwt.stringClaim(access, "sub") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's token names no user")
        val tokens = TokenSet(
            accessToken = access,
            refreshToken = response.str("refresh_token"),
            expiresAt = response.int("expires_in")?.let { System.currentTimeMillis() / 1000 + it } ?: Jwt.expiresAt(access),
            account = email,
            extra = mapOf(EXTRA_USER_ID to userId, EXTRA_EMAIL to email),
        )
        return Session(tokens, userKey, userId, email)
    }

    /**
     * `POST /connect/token`, answering what the server asks for on the way: a two-step login code (authenticator app or email)
     * and the new-device verification code Bitwarden emails. Codes are only sent in this request, never kept.
     */
    private fun token(form: Map<String, String>, interaction: SignInInteraction, email: String?, hash: String?): JsonObject {
        var extra = emptyMap<String, String>()
        repeat(MAX_LOGIN_ROUNDS) {
            val response = api.token(form + extra, email)
            if (response.isSuccess) return response.obj("Sign-in")
            val body = runCatching { JsonParser.parseString(response.body).asJsonObject }.getOrNull()
            if (response.status == 400 && body != null) {
                val providers = twoFactorProviders(body)
                if (providers != null) {
                    extra = twoFactor(providers, body, interaction, email, hash)
                    return@repeat
                }
                if (BitwardenApi.message(response)?.contains("new device verification required", ignoreCase = true) == true) {
                    val otp = interaction.askText("Bitwarden new device verification", "Bitwarden emailed a verification code to the account's address. Code:")
                        ?: throw SecretProviderException(Kind.CANCELLED, "Bitwarden asks to verify this new device with the code it emailed; sign in again to enter it")
                    extra = mapOf("newDeviceOtp" to otp.trim())
                    return@repeat
                }
                if (body.str("SsoOrganizationIdentifier") != null) {
                    throw SecretProviderException(Kind.CONFIGURATION, "The account's organization requires single sign-on: choose the Single sign-on method")
                }
            }
            throw loginFailure(response)
        }
        throw SecretProviderException(Kind.AUTH_REQUIRED, "Bitwarden kept asking for codes; sign in again")
    }

    /** The two-step login providers a 400 asks for (`TwoFactorProviders2` keys, else `TwoFactorProviders`), or null. */
    private fun twoFactorProviders(body: JsonObject): List<Int>? {
        body.ci("TwoFactorProviders2")?.takeIf { it.isJsonObject }?.asJsonObject?.keySet()?.mapNotNull { it.toIntOrNull() }?.takeIf { it.isNotEmpty() }?.let { return it }
        return body.ci("TwoFactorProviders")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.mapNotNull { e -> runCatching { e.asString.toInt() }.getOrNull() }?.takeIf { it.isNotEmpty() }
    }

    private fun twoFactor(providers: List<Int>, body: JsonObject, interaction: SignInInteraction, email: String?, hash: String?): Map<String, String> {
        val supported = providers.filter { it == TWO_FACTOR_AUTHENTICATOR || it == TWO_FACTOR_EMAIL }.sorted()
        if (supported.isEmpty()) {
            throw SecretProviderException(
                Kind.CONFIGURATION,
                "The account's two-step login (${providers.joinToString { providerName(it) }}) isn't supported here; " +
                    "add an authenticator app or email as a method, or sign in with the personal API key",
            )
        }
        val provider = if (supported.size > 1 && interaction.canChoose) {
            interaction.choose("Bitwarden two-step login", supported, ::providerName, supported.first())
                ?: throw SecretProviderException(Kind.CANCELLED, "Two-step login cancelled")
        } else {
            supported.first()
        }
        val prompt = if (provider == TWO_FACTOR_EMAIL) {
            val obscured = body.objOrNull("TwoFactorProviders2")?.objOrNull(provider.toString())?.str("Email")
            if (email != null) api.sendEmailLoginCode(email, hash, body.str("SsoEmail2faSessionToken"))
            "Enter the code Bitwarden emailed${obscured?.let { " to $it" }.orEmpty()}:"
        } else {
            "Enter the 6-digit code from your authenticator app:"
        }
        val code = interaction.askText("Bitwarden two-step login", prompt)
            ?: throw SecretProviderException(Kind.CANCELLED, "Bitwarden asks for a two-step login code; sign in again to enter it")
        return mapOf("twoFactorToken" to code.replace(" ", "").trim(), "twoFactorProvider" to provider.toString(), "twoFactorRemember" to "0")
    }

    private fun providerName(type: Int) = when (type) {
        TWO_FACTOR_AUTHENTICATOR -> "Authenticator app"
        TWO_FACTOR_EMAIL -> "Email"
        2, 6 -> "Duo"
        3 -> "YubiKey"
        4, 7 -> "FIDO2 / WebAuthn"
        else -> "type $type"
    }

    private fun loginFailure(response: BitwardenApi.Response): SecretProviderException {
        val message = BitwardenApi.message(response)
        return when {
            response.status == 400 || response.status == 401 -> SecretProviderException(
                Kind.AUTH_REQUIRED,
                "Bitwarden refused the sign-in" + (message?.let { ": $it" } ?: ": check the email, the master password or the API key"),
            )
            else -> BitwardenApi.failure(response, "Signing in to Bitwarden")
        }
    }

    // ---- Session -------------------------------------------------------------------------------------------------------

    /**
     * Stores [session] in the password storage: with the user key when the vault is never locked, else without it, the key then
     * kept in memory only ([BitwardenVaultLock.keep]).
     */
    private fun store(session: Session) {
        val key = session.userKey
        val extra = session.tokens.extra - EXTRA_USER_KEY
        val stored = if (!lockPolicy.inMemory && key != null) {
            val bytes = key.bytes()
            try {
                extra + (EXTRA_USER_KEY to BitwardenCrypto.b64(bytes))
            } finally {
                bytes.fill(0)
            }
        } else {
            extra
        }
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, session.tokens.copy(extra = stored).toJson())
        if (lockPolicy.inMemory && key != null) BitwardenVaultLock.keep(connection.id, session.userId, key, lockPolicy)
        cached = session
    }

    /**
     * The stored session, with the user key from the password storage (lock `never`) or from memory (otherwise; null while
     * locked). The storage follows the option at once: a stored key is moved to memory and the session rewritten without it
     * when the vault locks; a key in memory is stored again when the option went back to `never`.
     */
    private fun load(): Session? {
        val tokens = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)?.let(TokenSet::fromJson) ?: return null
        val userId = tokens.extra[EXTRA_USER_ID] ?: return null
        val email = tokens.extra[EXTRA_EMAIL] ?: tokens.account.orEmpty()
        val storedKey = tokens.extra[EXTRA_USER_KEY]?.let { b64 ->
            runCatching {
                val bytes = BitwardenCrypto.unb64(b64)
                try {
                    SymmetricKey.of(bytes)
                } finally {
                    bytes.fill(0)
                }
            }.getOrNull()
        }
        val memoryKey = BitwardenVaultLock.key(connection.id, userId, lockPolicy)
        val plain = tokens.copy(extra = tokens.extra - EXTRA_USER_KEY)
        if (!lockPolicy.inMemory) {
            val session = Session(plain, storedKey ?: memoryKey, userId, email)
            if (memoryKey != null) {
                if (storedKey == null) store(session)
                BitwardenVaultLock.release(connection.id)
            }
            return session
        }
        var key = memoryKey
        if (EXTRA_USER_KEY in tokens.extra) {
            // Stored before the lock was set (or by an earlier version): the key leaves the password storage now
            if (key == null && storedKey != null) {
                BitwardenVaultLock.keep(connection.id, userId, storedKey, lockPolicy)
                key = storedKey
            } else {
                storedKey?.wipe()
            }
            CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, plain.toJson())
        }
        return Session(plain, key, userId, email)
    }

    /** [session] with the key in memory as it is now: checked (its idle deadline) and marked as used on every use. */
    private fun current(session: Session): Session =
        if (!lockPolicy.inMemory) session else Session(session.tokens, BitwardenVaultLock.key(connection.id, session.userId, lockPolicy), session.userId, session.email)

    /**
     * The session with a valid access token, renewed when it expired (one renewal at a time per connection). Fails as locked
     * when there is no user key, unless not [needKey] (unlocking needs only the tokens).
     */
    private fun session(forceRenew: Boolean = false, needKey: Boolean = true): Session {
        val session = tokenSession(forceRenew)
        if (needKey && session.userKey == null) throw locked()
        return session
    }

    private fun tokenSession(forceRenew: Boolean): Session {
        val current = cached?.let(::current) ?: load() ?: throw notSignedIn()
        if (!forceRenew && !current.tokens.isExpired()) return current.also { cached = it }
        synchronized(locks.computeIfAbsent(connection.id) { Any() }) {
            // Another thread may have renewed it meanwhile
            val stored = load() ?: throw notSignedIn()
            if (stored.tokens.accessToken != current.tokens.accessToken && !stored.tokens.isExpired()) return stored.also { cached = it }
            val response = when {
                stored.tokens.refreshToken != null -> api.token(
                    mapOf("grant_type" to "refresh_token", "refresh_token" to stored.tokens.refreshToken, "client_id" to BitwardenApi.CLIENT_ID),
                )
                method == BitwardenAuthMethods.API_KEY -> api.token(apiKeyForm())
                else -> throw notSignedIn()
            }
            if (!response.isSuccess) {
                if (response.status in 400..401) {
                    CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
                    cached = null
                    throw SecretProviderException(Kind.AUTH_REQUIRED, "The Bitwarden session expired; sign in again")
                }
                throw BitwardenApi.failure(response, "Renewing the Bitwarden session")
            }
            val o = response.obj("Renewing the session")
            val access = o.str("access_token") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden sent no access token")
            val renewed = Session(
                stored.tokens.copy(
                    accessToken = access,
                    refreshToken = o.str("refresh_token") ?: stored.tokens.refreshToken,
                    expiresAt = o.int("expires_in")?.let { System.currentTimeMillis() / 1000 + it } ?: Jwt.expiresAt(access),
                ),
                stored.userKey,
                stored.userId,
                stored.email,
            )
            store(renewed)
            return renewed
        }
    }

    private fun notSignedIn() = SecretProviderException(Kind.AUTH_REQUIRED, "Not signed in to Bitwarden (${connection.name}); sign in to unlock the vault")

    private fun locked() = SecretProviderException(Kind.AUTH_REQUIRED, "The Bitwarden vault (${connection.name}) is locked; sign in to unlock it")

    /** An API call with the session's token; a 401 renews the token once and retries. Needs the vault unlocked unless not [needKey]. */
    private fun <T> authorized(needKey: Boolean = true, call: (token: String) -> T): T {
        val session = session(needKey = needKey)
        return try {
            call(session.tokens.accessToken)
        } catch (e: SecretProviderException) {
            if (e.kind != Kind.AUTH_REQUIRED) throw e
            call(session(forceRenew = true, needKey = needKey).tokens.accessToken)
        }
    }

    override fun checkLock() {
        if (lockPolicy.inMemory) {
            // Locked (or past its idle deadline, which locks it now): nothing decrypted may answer from memory
            if (BitwardenVaultLock.key(connection.id, null, lockPolicy) == null) forgetMemory(connection.id)
        } else if (BitwardenVaultLock.isUnlocked(connection.id)) {
            // The option went back to never: the key in memory is stored with the session again (no network)
            load()
        }
    }

    // ---- Reading -------------------------------------------------------------------------------------------------------

    override fun revision(): String? = authorized { api.get("/accounts/revision-date", it, "Checking the vault for changes").body.trim() }.takeIf { it.isNotEmpty() }

    override fun loadVault(): BwVault {
        val sync = authorized { api.get("/sync?excludeDomains=true", it, "Syncing the Bitwarden vault").obj("Sync") }
        val session = session()
        // The first use of the connection in this IDE session: a weak KDF is pointed out once (never changed without asking)
        BitwardenKdfUpgrade.check(connection, session.email, afterSignIn = false) { api.prelogin(session.email) }
        val problems = mutableListOf<String>()
        val profile = sync.objOrNull("profile") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden's sync has no profile")

        val orgKeys = HashMap<String, SymmetricKey>()
        val organizations = mutableListOf<BwOrganization>()
        val orgs = profile.array("organizations")
        if (orgs.isNotEmpty()) {
            val privateKey = try {
                val wrapped = profile.str("privateKey")
                    ?: profile.objOrNull("accountKeys")?.objOrNull("publicKeyEncryptionKeyPair")?.str("wrappedPrivateKey")
                    ?: throw SecretProviderException(Kind.SERVER, "the account has no private key")
                BitwardenCrypto.decrypt(wrapped, session.key)
            } catch (e: SecretProviderException) {
                problems += "Organization items can't be read: ${e.message}"
                null
            }
            for (org in orgs) {
                val id = org.str("id") ?: continue
                val name = org.str("name") ?: id
                organizations += BwOrganization(id, name)
                val key = org.str("key") ?: continue
                if (privateKey == null) continue
                try {
                    orgKeys[id] = SymmetricKey.of(BitwardenCrypto.rsaDecrypt(key, privateKey))
                } catch (e: SecretProviderException) {
                    problems += "Organization \"$name\" can't be read: ${e.message}"
                }
            }
            privateKey?.fill(0)
        }
        keys[connection.id] = Keys(session.key, orgKeys, session.userId)

        val folders = sync.array("folders").mapNotNull { f ->
            val id = f.str("id") ?: return@mapNotNull null
            try {
                BwFolder(id, BitwardenCrypto.decryptString(f.str("name").orEmpty(), session.key))
            } catch (e: SecretProviderException) {
                problems += "A folder ($id) can't be read: ${e.message}"
                null
            }
        }
        val collections = sync.array("collections").mapNotNull { c ->
            val id = c.str("id") ?: return@mapNotNull null
            val org = c.str("organizationId") ?: return@mapNotNull null
            val key = orgKeys[org] ?: return@mapNotNull null
            try {
                BwCollection(id, org, BitwardenCrypto.decryptString(c.str("name").orEmpty(), key))
            } catch (e: SecretProviderException) {
                problems += "A collection ($id) can't be read: ${e.message}"
                null
            }
        }
        val ciphers = sync.array("ciphers").mapNotNull { c ->
            if (c.ci("deletedDate")?.isJsonNull == false) return@mapNotNull null
            val cipher = decryptCipher(c, Keys(session.key, orgKeys, session.userId))
            cipher.problem?.let { problems += "Item ${cipher.id} can't be read: $it" }
            cipher
        }
        return BwVault(session.email, folders, collections, organizations, ciphers, problems)
    }

    /** The keys a cipher may be encrypted with: the user key and the organizations'. Kept in memory after a sync, for writes. */
    private class Keys(val user: SymmetricKey, val orgs: Map<String, SymmetricKey>, val userId: String) {
        override fun toString() = "Keys(orgs=${orgs.size})"
    }

    private fun keys(): Keys {
        // Keys kept after a sync are used only while the vault is unlocked (this also marks it as used)
        if (lockPolicy.inMemory) session()
        return keys[connection.id] ?: run {
        loadVault()
            keys[connection.id] ?: throw SecretProviderException(Kind.SERVER, "The vault's keys could not be read")
        }
    }

    /** The key that encrypts [c]'s values: its own item key, decrypted with its organization's or the user's key. */
    private fun cipherKey(c: JsonObject, keys: Keys): SymmetricKey {
        val org = c.str("organizationId")
        val outer = if (org != null) {
            keys.orgs[org] ?: throw SecretProviderException(Kind.SERVER, "its organization's key is not available")
        } else {
            keys.user
        }
        val itemKey = c.str("key")?.takeIf { it.isNotBlank() } ?: return outer
        val bytes = BitwardenCrypto.decrypt(itemKey, outer)
        return try {
            SymmetricKey.of(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun decryptCipher(c: JsonObject, keys: Keys): BwCipher {
        val id = c.str("id").orEmpty()
        val base = BwCipher(
            id = id,
            organizationId = c.str("organizationId"),
            folderId = c.str("folderId"),
            collectionIds = c.strings("collectionIds"),
            type = c.int("type") ?: 0,
            name = id,
            notes = null,
            login = null,
            fields = emptyList(),
            revisionDate = c.str("revisionDate"),
            viewPassword = c.ci("viewPassword")?.takeIf { it.isJsonPrimitive }?.asBoolean ?: true,
        )
        return try {
            val key = cipherKey(c, keys)
            fun dec(value: String?) = BitwardenCrypto.decryptOrNull(value, key)
            val login = c.objOrNull("login")?.let { l ->
                BwLogin(
                    username = dec(l.str("username")),
                    password = dec(l.str("password")),
                    totp = dec(l.str("totp")),
                    uris = l.array("uris").mapNotNull { dec(it.str("uri")) },
                )
            }
            base.copy(
                name = dec(c.str("name")) ?: id,
                notes = dec(c.str("notes")),
                login = login,
                fields = c.array("fields").map { f ->
                    val type = f.int("type") ?: BwField.TEXT
                    BwField(dec(f.str("name")).orEmpty(), if (type == BwField.LINKED) null else dec(f.str("value")), type)
                },
            )
        } catch (e: SecretProviderException) {
            if (e.kind == Kind.CANCELLED) throw e
            base.copy(problem = e.message ?: "it could not be decrypted")
        }
    }

    // ---- Writing -------------------------------------------------------------------------------------------------------

    override fun edit(cipherId: String): BwItemEdit {
        val json = authorized { api.get("/ciphers/${enc(cipherId)}", it, "Reading the item").obj("Reading the item") }
        val keys = keys()
        val item = decryptCipher(json, keys)
        item.problem?.let { throw SecretProviderException(Kind.SERVER, "Item ${item.id} can't be changed: $it") }
        return NativeItemEdit(json, item, cipherKey(json, keys))
    }

    override fun save(edit: BwItemEdit) {
        edit as NativeItemEdit
        edit.addPasswordHistory()
        val body = edit.json.deepCopy()
        // What the response has that the request model doesn't take (attachments are keyed differently there and kept as they are)
        for (name in listOf("attachments", "data", "object", "permissions", "edit", "viewPassword", "organizationUseTotp", "creationDate", "deletedDate", "archivedDate")) {
            body.keySet().filter { it.equals(name, ignoreCase = true) }.forEach(body::remove)
        }
        edit.item.revisionDate?.let { body.addProperty("lastKnownRevisionDate", it) }
        body.addProperty("encryptedFor", keys().userId)
        try {
            authorized { api.put("/ciphers/${enc(edit.item.id)}", it, body, "Saving item \"${edit.item.name}\"") }
        } catch (e: SecretProviderException) {
            if (e.message?.contains("out of date", ignoreCase = true) == true) {
                throw SecretProviderException(Kind.CONFIGURATION, "Item \"${edit.item.name}\" changed in Bitwarden since it was read; refresh and try again", e)
            }
            throw e
        } finally {
            forgetMemory(connection.id, keepKeys = true)
        }
    }

    override fun create(item: BwNewItem): String {
        val keys = keys()
        val key = item.organizationId?.let { keys.orgs[it] ?: throw SecretProviderException(Kind.SERVER, "The organization's key is not available") } ?: keys.user
        val cipher = JsonObject().apply {
            addProperty("type", BwCipher.LOGIN)
            addProperty("organizationId", item.organizationId)
            addProperty("folderId", item.folderId)
            addProperty("name", BitwardenCrypto.encryptString(item.name, key))
            addProperty("notes", item.notes?.takeIf { it.isNotEmpty() }?.let { BitwardenCrypto.encryptString(it, key) })
            addProperty("favorite", false)
            addProperty("reprompt", 0)
            add("login", JsonObject().apply {
                add("username", JsonNull.INSTANCE)
                addProperty("password", BitwardenCrypto.encryptString(item.password, key))
                add("totp", JsonNull.INSTANCE)
                add("uris", JsonNull.INSTANCE)
            })
            add("fields", JsonNull.INSTANCE)
            addProperty("encryptedFor", keys.userId)
        }
        try {
            val response = authorized { token ->
                if (item.organizationId != null) {
                    val body = JsonObject().apply {
                        add("cipher", cipher)
                        add("collectionIds", JsonArray().apply { item.collectionIds.forEach(::add) })
                    }
                    api.post("/ciphers/create", token, body, "Creating item \"${item.name}\"")
                } else {
                    api.post("/ciphers", token, cipher, "Creating item \"${item.name}\"")
                }
            }
            return response.obj("Creating the item").str("id") ?: throw SecretProviderException(Kind.SERVER, "Bitwarden didn't return the new item's ID")
        } finally {
            forgetMemory(connection.id, keepKeys = true)
        }
    }

    /**
     * One item's JSON as read, changed in place: only the values a change names are encrypted anew (as type 2, with the item's
     * own key when it has one); everything else is sent back as it was read. Before saving, [addPasswordHistory] keeps the
     * password history as Bitwarden's clients do.
     */
    private class NativeItemEdit(val json: JsonObject, override val item: BwCipher, private val key: SymmetricKey) : BwItemEdit {
        /** The plain password and custom fields as the edit leaves them, compared with [item] for the history. */
        private var password: String? = item.login?.password
        private val plainFields: MutableList<BwField> = item.fields.toMutableList()
        private var historyAdded = false

        /**
         * What Bitwarden's clients do on every save (`CipherService.updateModelfromExistingCipher`, then
         * `adjustPasswordHistoryLength`): a replaced login password, then every hidden field of the item as read (with a name and
         * a value) that the edit removed, renamed or gave another value, is put first in the item's password history, a field as
         * `name: value`; the history keeps the newest [MAX_PASSWORD_HISTORY] entries. Matched by exact name, the first hidden field
         * of that name. Text and boolean fields have no history.
         */
        fun addPasswordHistory() {
            if (historyAdded) return
            historyAdded = true
            val now = Instant.now().toString()
            val added = ArrayList<String>()
            val old = item.login?.password
            if (item.type == BwCipher.LOGIN && !old.isNullOrEmpty() && old != password) {
                added.add(0, old)
                login(BwBuiltin.PASSWORD).setCi("passwordRevisionDate", com.google.gson.JsonPrimitive(now))
            }
            val hiddenNow = plainFields.filter { it.type == BwField.HIDDEN && it.name.isNotEmpty() }
            item.fields.filter { it.type == BwField.HIDDEN && it.name.isNotEmpty() && !it.value.isNullOrEmpty() }.forEach { was ->
                val now = hiddenNow.firstOrNull { it.name == was.name }
                if (now == null || now.value.orEmpty() != was.value) added.add(0, "${was.name}: ${was.value}")
            }
            if (added.isEmpty()) return
            val history = json.ci("passwordHistory")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()
            val updated = JsonArray()
            added.forEach { entry ->
                updated.add(JsonObject().apply {
                    addProperty("lastUsedDate", now)
                    add("password", enc(entry))
                })
            }
            history.forEach(updated::add)
            json.setCi("passwordHistory", JsonArray().apply { updated.take(MAX_PASSWORD_HISTORY).forEach(::add) })
        }

        private fun enc(value: String?): JsonElement =
            value?.takeIf { it.isNotEmpty() }?.let { com.google.gson.JsonPrimitive(BitwardenCrypto.encryptString(it, key)) } ?: JsonNull.INSTANCE

        private fun login(builtin: BwBuiltin): JsonObject {
            if (item.type != BwCipher.LOGIN) {
                throw SecretProviderException(Kind.CONFIGURATION, "\"${item.name}\" isn't a login item, so it has no ${builtin.key}; add a custom field instead")
            }
            return json.objOrNull("login") ?: JsonObject().also { json.add("login", it) }
        }

        override fun setBuiltin(builtin: BwBuiltin, value: String?) {
            val plain = value?.takeIf { it.isNotEmpty() }
            when (builtin) {
                BwBuiltin.NOTES -> json.setCi("notes", enc(plain))
                BwBuiltin.USERNAME -> login(builtin).setCi("username", enc(plain))
                BwBuiltin.TOTP -> login(builtin).setCi("totp", enc(plain))
                BwBuiltin.PASSWORD -> {
                    // The replaced password goes to the history when saving (addPasswordHistory)
                    login(builtin).setCi("password", enc(plain))
                    password = plain
                }
                BwBuiltin.URI -> {
                    val login = login(builtin)
                    val uris = login.ci("uris")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray().also { login.setCi("uris", it) }
                    when {
                        plain == null -> if (uris.size() > 0) uris.remove(0)
                        uris.size() == 0 -> uris.add(JsonObject().apply { add("match", JsonNull.INSTANCE) })
                    }
                    if (plain != null) {
                        val first = uris[0].asJsonObject
                        first.setCi("uri", enc(plain))
                        // The checksum Bitwarden's clients check before using a URI: base64(SHA-256(uri)), encrypted
                        first.setCi("uriChecksum", enc(BitwardenCrypto.b64(BitwardenCrypto.sha256(plain.toByteArray(StandardCharsets.UTF_8)))))
                    }
                }
            }
        }

        private fun fields(): JsonArray = json.ci("fields")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray().also { json.setCi("fields", it) }

        override fun addField(name: String, value: String, type: Int) {
            plainFields.add(BwField(name, value, type))
            fields().add(JsonObject().apply {
                add("name", enc(name))
                add("value", enc(value))
                addProperty("type", type)
                add("linkedId", JsonNull.INSTANCE)
            })
        }

        override fun setFieldValue(index: Int, value: String) {
            plainFields[index] = plainFields[index].copy(value = value)
            fields()[index].asJsonObject.setCi("value", enc(value))
        }

        override fun renameField(index: Int, name: String) {
            plainFields[index] = plainFields[index].copy(name = name)
            fields()[index].asJsonObject.setCi("name", enc(name))
        }

        override fun removeField(index: Int) {
            plainFields.removeAt(index)
            fields().remove(index)
        }
    }

    companion object {
        private val LOG = logger<BitwardenNative>()

        val SSO_PORTS = 8065..8070
        private const val HTML = "text/html; charset=utf-8"
        private const val MAX_PASSWORD_ATTEMPTS = 3
        private const val MAX_LOGIN_ROUNDS = 5
        private const val MAX_PASSWORD_HISTORY = 5
        const val TWO_FACTOR_AUTHENTICATOR = 0
        const val TWO_FACTOR_EMAIL = 1

        const val EXTRA_USER_KEY = "userKey"
        const val EXTRA_USER_ID = "userId"
        const val EXTRA_EMAIL = "email"

        private val locks = ConcurrentHashMap<String, Any>()
        private val keys = ConcurrentHashMap<String, Keys>()

        /**
         * Forgets the vault and, unless [keepKeys], the decrypted keys kept in memory for [connectionId]. With null, every
         * connection's, and the user keys of locking vaults too ([BitwardenVaultLock.lockAll]), as a restart would.
         */
        fun forgetMemory(connectionId: String?, keepKeys: Boolean = false) {
            BitwardenVaultMemory.forget(connectionId)
            if (keepKeys) return
            if (connectionId == null) {
                keys.clear()
                BitwardenVaultLock.lockAll()
            } else {
                keys.remove(connectionId)
            }
        }

        private fun enc(value: String) = URLEncoder.encode(value, StandardCharsets.UTF_8)

        private fun page(message: String) =
            """<!doctype html><html><head><meta charset="utf-8"><title>EnvBridge</title></head>""" +
                """<body style="font-family:sans-serif;margin:3em"><p>${message.replace("<", "&lt;")}</p></body></html>"""

        /** The objects of the array member [name] (missing or null: none). */
        private fun JsonObject.array(name: String): List<JsonObject> =
            ci(name)?.takeIf { it.isJsonArray }?.asJsonArray?.filter { it.isJsonObject }?.map { it.asJsonObject }.orEmpty()

        /** The strings of the array member [name]. */
        private fun JsonObject.strings(name: String): List<String> =
            ci(name)?.takeIf { it.isJsonArray }?.asJsonArray?.filter { it.isJsonPrimitive }?.map { it.asString }.orEmpty()

        /** Sets [name], replacing a member of that name in any letter case (responses may use either). */
        private fun JsonObject.setCi(name: String, value: JsonElement) {
            val existing = keySet().firstOrNull { it.equals(name, ignoreCase = true) } ?: name
            add(existing, value)
        }
    }
}
