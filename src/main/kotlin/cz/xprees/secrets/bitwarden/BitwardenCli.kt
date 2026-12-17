package cz.xprees.secrets.bitwarden

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import com.intellij.openapi.application.PathManager
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.progress.ProcessCanceledException
import com.intellij.openapi.progress.ProgressManager
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.ci
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.int
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.objOrNull
import cz.xprees.secrets.bitwarden.BitwardenApi.Companion.str
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.auth.TokenSet
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.CliLookup
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Reads and writes through the Bitwarden CLI (`bw`) the user installed, as a child process. Three sign-in methods, like the
 * native client's: email and master password (two-step login codes asked for), the personal API key (its `client_id` /
 * `client_secret` from the IDE's password storage, then `bw unlock`), and single sign-on (`bw login --sso`, in the browser `bw`
 * opens, then `bw unlock`). Before `bw` gets the master password, a weak KDF needs the user's consent ([confirmKdf]).
 *
 * Slower than the native client: every call starts Node (about a second), and a vault read more than
 * [BitwardenClient.REUSE_MS] old syncs again (there is no cheaper change marker, see [revision]).
 *
 * - **Isolated**: every connection has its own `bw` state, `BITWARDENCLI_APPDATA_DIR` = `<IDE system dir>/envbridge-bitwarden/
 *   <connection>`, so EnvBridge never changes the user's own `bw` login or server setting (and two connections to different
 *   servers don't fight over one). Reusing the user's own `bw` login would save one sign-in, but `bw` keeps one session per data
 *   directory: unlocking there would invalidate the session key the user's shell holds, and pointing it at the connection's
 *   server would change their configuration. That is not a strong enough reason, so it isn't offered.
 * - **The master password** is never on the command line and never stored, see [withPassword].
 * - **The session key** (`BW_SESSION`, what `bw unlock --raw` prints) is kept in the IDE's password storage as the connection's
 *   session and given to `bw` only in its environment, never as `--session`. Sign Out logs `bw` out and deletes its directory.
 * - Inherited `BW_*` variables (a `BW_SESSION`, `BW_CLIENTID`… of the user's shell) and `BITWARDENCLI_APPDATA_DIR` are removed;
 *   `BW_NOINTERACTION` keeps `bw` from ever waiting for input. Nothing `bw` prints is logged; its error text is shown shortened.
 * - Writes hand `bw create item` / `bw edit item` the item's JSON (base64, as `bw encode` would make it) on stdin, never a value
 *   on the command line.
 */
class BitwardenCli(private val connection: SecretConnection) : BitwardenBackend {

    override val webVaultUrl: String get() = BitwardenUrls.of(connection.baseUrl).webVault

    override fun signIn(interaction: SignInInteraction): String {
        executable()
        CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
        // A fresh start in the connection's own directory: bw refuses to change the server while logged in
        runCatching { run(listOf("logout")) }
        run(listOf("config", "server", connection.baseUrl.trimEnd('/')))
        val email = connection.option(BitwardenAuthMethods.OPTION_EMAIL)?.trim()?.takeIf { it.isNotEmpty() }
        var upgradeAgreed = false
        val session = try {
            login(email, interaction, again = false) { upgradeAgreed = true }
        } catch (e: SessionLost) {
            if (!upgradeAgreed) throw e
            // bw raised the KDF as agreed, and that ends every session of the account, its own too: once more, now at 600,000
            interaction.status("Bitwarden raised the account's password hashing; signing in again…")
            runCatching { run(listOf("logout")) }
            login(email, interaction, again = true) {}
        }
        val status = runCatching { json(run(listOf("status"), session = session)).asJsonObject }.getOrNull()
        if (status?.str("status") != "unlocked") {
            throw SecretProviderException(Kind.AUTH_REQUIRED, "The Bitwarden CLI did not unlock the vault; sign in again")
        }
        val account = status.str("userEmail") ?: email ?: connection.name
        CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, TokenSet(accessToken = session, account = account).toJson())
        return account
    }

    /** One sign-in by the connection's method; returns the session key. [agreed] is called when the user agreed to a KDF upgrade. */
    private fun login(email: String?, interaction: SignInInteraction, again: Boolean, agreed: () -> Unit): String {
        // After bw raised the KDF it signed every device out: the next password prompt says why it is asked again
        passwordNote = if (again) "Bitwarden raised the account's password hashing and signed out every device. " else ""
        return when (connection.authMethodId) {
            BitwardenAuthMethods.CLI_PASSWORD -> {
                email ?: throw SecretProviderException(Kind.CONFIGURATION, "Connection '${connection.name}' has no email; edit it in the settings")
                // bw would raise a weak KDF while logging in: ask before it does
                if (confirmKdf(email, interaction)) agreed()
                passwordLogin(email, interaction)
            }
            BitwardenAuthMethods.CLI_API_KEY -> {
                interaction.status("Signing in to Bitwarden with the personal API key…")
                val missing = "Connection '${connection.name}' has no personal API key; edit it in the settings"
                val clientId = secret(BitwardenAuthMethods.OPTION_CLIENT_ID) ?: throw SecretProviderException(Kind.CONFIGURATION, missing)
                val clientSecret = secret(BitwardenAuthMethods.OPTION_CLIENT_SECRET) ?: throw SecretProviderException(Kind.CONFIGURATION, missing)
                // bw reads the API key from these variables (or asks for it); like the password, never on the command line
                run(listOf("login", "--apikey"), environment = mapOf("BW_CLIENTID" to clientId, "BW_CLIENTSECRET" to clientSecret), cancelled = interaction::isCancelled)
                unlockAfterLogin(interaction, agreed)
            }
            BitwardenAuthMethods.CLI_SSO -> {
                interaction.status("Complete the single sign-on in the browser the Bitwarden CLI opened…")
                val identifier = connection.option(BitwardenAuthMethods.OPTION_SSO_IDENTIFIER)?.trim()?.takeIf { it.isNotEmpty() }
                run(listOfNotNull("login", "--sso", identifier?.let(::positional)), timeoutMs = SSO_TIMEOUT_MS, cancelled = interaction::isCancelled)
                unlockAfterLogin(interaction, agreed)
            }
            else -> throw SecretProviderException(Kind.CONFIGURATION, "Unknown sign-in method '${connection.authMethodId}'")
        }
    }

    /**
     * After an API key or SSO login (bw holds tokens but not the vault key yet): the account's email from `bw status`, the KDF
     * consent, then the unlock. A failure or Cancel logs bw out again, so nothing of the half-done sign-in stays behind.
     */
    private fun unlockAfterLogin(interaction: SignInInteraction, agreed: () -> Unit): String = try {
        val email = runCatching { json(run(listOf("status"))).asJsonObject.str("userEmail") }.getOrNull()?.takeIf { it.isNotBlank() }
        if (confirmKdf(email, interaction)) agreed()
        unlock(interaction, email)
    } catch (e: Throwable) {
        runCatching { run(listOf("logout")) }
        throw e
    }

    /**
     * `bw` raises an account's PBKDF2 iterations below 600,000 to 600,000 when it logs in or unlocks (it re-derives the master
     * key, re-encrypts the user key and posts it to `/api/accounts/kdf`; other devices are logged out). The native client never
     * does that, so before the CLI may, the user agrees in [SignInInteraction.confirm]. The account's KDF is read with prelogin
     * (unauthenticated, as every client does before deriving the master key). Argon2id and PBKDF2 at 600,000 or more pass
     * silently; when the settings can't be read, the user is asked as well. Cancel stops the sign-in (CANCELLED). True when the
     * user agreed (bw will then end its own session too, and [signIn] signs in once more).
     */
    private fun confirmKdf(email: String?, interaction: SignInInteraction): Boolean {
        val kdf = if (email == null) {
            Result.failure(SecretProviderException(Kind.SERVER, "bw didn't tell the account's email"))
        } else {
            runCatching { BitwardenApi(BitwardenUrls.of(connection.baseUrl), BitwardenApi.deviceId(connection.id)).prelogin(email) }
        }
        kdf.exceptionOrNull()?.let { if (it is ProcessCanceledException) throw it }
        val settings = kdf.getOrNull()
        if (settings != null && !settings.isWeak) return false
        val message = if (settings != null) {
            SecretsBundle.message("auth.bitwarden.cli.kdf.message", email.orEmpty(), settings.iterations)
        } else {
            SecretsBundle.message("auth.bitwarden.cli.kdf.unknown", kdf.exceptionOrNull()?.message ?: "no answer", email.orEmpty())
        }
        if (!interaction.confirm(SecretsBundle.message("auth.bitwarden.cli.kdf.title"), message, SecretsBundle.message("auth.bitwarden.cli.kdf.ok"))) {
            throw SecretProviderException(Kind.CANCELLED, "Sign-in cancelled: the Bitwarden CLI would raise the account's password hashing")
        }
        return true
    }

    /** `bw login <email> --passwordenv … --raw`, repeated with `--method` / `--code` when two-step login asks for a code. */
    private fun passwordLogin(email: String, interaction: SignInInteraction): String {
        val address = positional(email)
        val password = askPassword(interaction, email, retry = false)
        try {
            val first = try {
                return session(withPassword(password) { env -> run(listOf("login", address, "--passwordenv", env.first, "--raw"), environment = mapOf(env), cancelled = interaction::isCancelled) })
            } catch (e: SecretProviderException) {
                if (e.message?.contains(CODE_REQUIRED, ignoreCase = true) != true) throw e
                e
            }
            // bw doesn't say which methods the account has: the user picks (authenticator app first, as bw's own prompt does)
            val methods = listOf(TWO_FACTOR_AUTHENTICATOR, TWO_FACTOR_EMAIL)
            val method = if (interaction.canChoose) {
                interaction.choose("Bitwarden two-step login", methods, ::methodName, TWO_FACTOR_AUTHENTICATOR)
                    ?: throw SecretProviderException(Kind.CANCELLED, "Two-step login cancelled")
            } else {
                TWO_FACTOR_AUTHENTICATOR
            }
            if (method == TWO_FACTOR_EMAIL) {
                // Without a code, bw has the server email one, then stops (it can't ask for it without interaction)
                runCatching { withPassword(password) { env -> run(listOf("login", address, "--passwordenv", env.first, "--method", "$method", "--raw"), environment = mapOf(env)) } }
            }
            val code = interaction.askText(
                "Bitwarden two-step login",
                if (method == TWO_FACTOR_EMAIL) "Enter the code Bitwarden emailed to $email:" else "Enter the 6-digit code from your authenticator app:",
            )?.replace(" ", "")?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw SecretProviderException(Kind.CANCELLED, "Bitwarden asks for a two-step login code; sign in again to enter it", first)
            return session(
                withPassword(password) { env ->
                    run(listOf("login", address, "--passwordenv", env.first, "--method", "$method", "--code", positional(code), "--raw"), environment = mapOf(env), cancelled = interaction::isCancelled)
                },
            )
        } finally {
            password.fill('\u0000')
        }
    }

    /** `bw unlock --passwordenv … --raw` after an API key or SSO login; up to three tries for a mistyped master password. */
    private fun unlock(interaction: SignInInteraction, email: String?): String {
        repeat(MAX_PASSWORD_ATTEMPTS) { attempt ->
            val password = askPassword(interaction, email, retry = attempt > 0)
            try {
                return session(withPassword(password) { env -> run(listOf("unlock", "--passwordenv", env.first, "--raw"), environment = mapOf(env), cancelled = interaction::isCancelled) })
            } catch (e: SecretProviderException) {
                if (e is SessionLost || e.kind != Kind.AUTH_REQUIRED || attempt == MAX_PASSWORD_ATTEMPTS - 1) throw e
            } finally {
                password.fill('\u0000')
            }
        }
        error("unreachable")
    }

    private fun askPassword(interaction: SignInInteraction, email: String?, retry: Boolean): CharArray =
        interaction.askPassword(
            "Unlock Bitwarden",
            passwordNote + (if (retry) "The master password was wrong. " else "") + "Master password" + (email?.let { " for $it" }.orEmpty()) + ":",
        )?.takeIf { it.isNotEmpty() } ?: throw SecretProviderException(Kind.CANCELLED, "Bitwarden needs the master password to unlock the vault")

    /**
     * Runs [block] with the master password in a variable of a random name, for `--passwordenv <name>`.
     *
     * Why `--passwordenv`: `bw login` and `bw unlock` take the password as a positional argument (on the command line, which any
     * local user can read through `ps` or `/proc/<pid>/cmdline`), from `--passwordfile` (written to disk), from
     * `--passwordenv <variable>`, or from an interactive prompt. There is no stdin option: the prompt needs a terminal and is
     * off under `BW_NOINTERACTION`. A variable set only in this child's environment is the safest of these: a process's
     * environment is readable only by its own user and root (`/proc/<pid>/environ` is mode 0400), nothing is written to disk,
     * and the random name keeps it from colliding with, or being mistaken for, a variable of the user's. The JVM can hand a
     * child its environment only as Strings, so that copy can't be wiped; it lives only until the call returns. The caller
     * wipes the [password] array itself.
     */
    private fun <T> withPassword(password: CharArray, block: (Pair<String, String>) -> T): T {
        val name = "ENVBRIDGE_BW_" + ByteArray(8).also(random::nextBytes).joinToString("") { "%02X".format(it) }
        return block(name to String(password))
    }

    /**
     * What `bw login|unlock --raw` printed: the session key. "undefined" is what bw prints when the session it made was lost
     * (after it raised the account's KDF, which signs every device out).
     */
    private fun session(output: String): String {
        val key = output.trim()
        if (key.isEmpty() || key == "undefined" || key.any { it.isWhitespace() }) throw SessionLost()
        return key
    }

    private class SessionLost : SecretProviderException(
        Kind.AUTH_REQUIRED,
        "The Bitwarden CLI signed in but gave no session key (it may have changed the account's key settings meanwhile); sign in again",
    )

    /** Put before the master password prompt (why it is asked again). */
    private var passwordNote = ""

    override fun signOut() {
        CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
        if (executableOrNull() != null) runCatching { run(listOf("logout")) }
        // The directory holds the CLI's encrypted vault copy and its tokens: nothing of the connection stays behind
        runCatching { appDataDir().toFile().takeIf { it.isDirectory }?.deleteRecursively() }
    }

    override fun hasCredentials(): Boolean = storedSession() != null

    /** The CLI has no cheaper change marker than syncing. */
    override fun revision(): String? = null

    override fun loadVault(): BwVault {
        val session = requireSession()
        run(listOf("sync"), session = session.accessToken)
        // Four independent reads of the local copy; each bw start takes about a second, so in parallel
        val lists = listOf("items", "folders", "collections", "organizations").map { what ->
            CompletableFuture.supplyAsync({ json(run(listOf("list", what), session = session.accessToken)) }, pool)
        }
        val (items, folders, collections, organizations) = try {
            lists.map { it.get(LIST_TIMEOUT_MS, TimeUnit.MILLISECONDS) }
        } catch (e: ExecutionException) {
            throw (e.cause as? SecretProviderException) ?: SecretProviderException(Kind.SERVER, "The Bitwarden CLI failed: ${e.cause?.message}", e)
        } catch (e: java.util.concurrent.TimeoutException) {
            throw SecretProviderException(Kind.NETWORK, "The Bitwarden CLI did not answer in time", e)
        }
        return BwVault(
            account = session.account ?: connection.name,
            folders = objects(folders).mapNotNull { f -> f.str("id")?.takeIf { it.isNotEmpty() }?.let { BwFolder(it, f.str("name").orEmpty()) } },
            collections = objects(collections).mapNotNull { c ->
                val id = c.str("id")?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                BwCollection(id, c.str("organizationId").orEmpty(), c.str("name").orEmpty())
            },
            organizations = objects(organizations).mapNotNull { o -> o.str("id")?.let { BwOrganization(it, o.str("name").orEmpty()) } },
            ciphers = objects(items).filter { it.str("deletedDate").isNullOrEmpty() }.map(::cipher),
        )
    }

    override fun edit(cipherId: String): BwItemEdit {
        val session = requireSession().accessToken
        // The latest copy, so the edit starts from what the server has (bw sends its revision date with the save)
        run(listOf("sync"), session = session)
        val json = json(run(listOf("get", "item", positional(cipherId)), session = session)).takeIf { it.isJsonObject }?.asJsonObject
            ?: throw SecretProviderException(Kind.SERVER, "The Bitwarden CLI sent an unexpected answer to get item")
        return CliItemEdit(json, cipher(json))
    }

    override fun save(edit: BwItemEdit) {
        val cli = edit as? CliItemEdit ?: throw IllegalArgumentException("Not an edit of the Bitwarden CLI")
        val id = cli.item.id
        run(listOf("edit", "item", positional(id)), session = requireSession().accessToken, input = encode(cli.json))
    }

    override fun create(item: BwNewItem): String {
        val json = JsonObject().apply {
            addProperty("type", BwCipher.LOGIN)
            addProperty("name", item.name)
            addProperty("notes", item.notes)
            addProperty("folderId", item.folderId)
            addProperty("organizationId", item.organizationId)
            add("collectionIds", JsonArray().apply { item.collectionIds.forEach(::add) })
            addProperty("favorite", false)
            addProperty("reprompt", 0)
            add("login", JsonObject().apply {
                add("username", JsonNull.INSTANCE)
                addProperty("password", item.password)
                add("totp", JsonNull.INSTANCE)
                add("uris", JsonArray())
            })
            add("fields", JsonArray())
        }
        val created = json(run(listOf("create", "item"), session = requireSession().accessToken, input = encode(json)))
        return created.takeIf { it.isJsonObject }?.asJsonObject?.str("id")
            ?: throw SecretProviderException(Kind.SERVER, "The Bitwarden CLI created the item but didn't say its ID")
    }

    /** What `bw encode` does: base64 of the JSON, which `bw create` / `bw edit` read from stdin. */
    private fun encode(json: JsonObject): String = Base64.getEncoder().encodeToString(json.toString().toByteArray(StandardCharsets.UTF_8))

    private fun storedSession(): TokenSet? = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION)?.let(TokenSet::fromJson)

    private fun requireSession(): TokenSet = storedSession()
        ?: throw SecretProviderException(Kind.AUTH_REQUIRED, "Not signed in to Bitwarden (connection '${connection.name}')")

    private fun secret(option: String): String? =
        CredentialVault.get(connection.id, CredentialVault.secretOptionSlot(option))?.trim()?.takeIf { it.isNotEmpty() }

    /** The connection's own `bw` data directory under the IDE's system directory. */
    fun appDataDir(): Path {
        val safe = connection.id.replace(Regex("[^A-Za-z0-9._-]"), "_")
        return (appDataRoot ?: Path.of(PathManager.getSystemPath(), "envbridge-bitwarden")).resolve(safe)
    }

    /**
     * Runs `bw <args>` and returns what it printed on stdout. [session] goes into `BW_SESSION`, [environment] (the password
     * variable, the API key) into the child's environment only; [input] (an item's base64 JSON, values included) is written to
     * stdin, else stdin is closed at once. None of them is ever logged or put on the command line.
     */
    fun run(
        args: List<String>,
        session: String? = null,
        environment: Map<String, String> = emptyMap(),
        input: String? = null,
        timeoutMs: Long = TIMEOUT_MS,
        cancelled: () -> Boolean = { false },
    ): String {
        val executable = executable()
        val dir = appDataDir()
        Files.createDirectories(dir)
        // runs in its own app data directory, never the IDE's working directory (which may be the project)
        val builder = ProcessBuilder(listOf(executable.toString()) + args).directory(dir.toFile())
        val env = builder.environment()
        env.keys.removeIf { it.startsWith("BW_") || it == "BITWARDENCLI_APPDATA_DIR" }
        env["BITWARDENCLI_APPDATA_DIR"] = dir.toString()
        env["BW_NOINTERACTION"] = "true"
        session?.let { env["BW_SESSION"] = it }
        env.putAll(environment)
        environmentOverrides.forEach { (key, value) -> if (value == null) env.remove(key) else env[key] = value }
        val process = try {
            builder.start()
        } catch (e: IOException) {
            throw SecretProviderException(Kind.CONFIGURATION, "Cannot run the Bitwarden CLI ($executable): ${e.message ?: e.javaClass.simpleName}", e)
        }
        val what = args.take(2).filterNot { it.startsWith("-") || '@' in it }.joinToString(" ")
        try {
            val stdout = Drain(process.inputStream, MAX_OUTPUT_BYTES)
            val stderr = Drain(process.errorStream, MAX_ERROR_BYTES)
            if (input == null) {
                process.outputStream.close()
            } else {
                Thread({
                    try {
                        process.outputStream.use { it.write(input.toByteArray(StandardCharsets.UTF_8)) }
                    } catch (_: IOException) {
                        // the process ended or was killed
                    }
                }, "EnvBridge bw writer").apply { isDaemon = true; start() }
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutOverrideMs ?: timeoutMs)
            while (!process.waitFor(POLL_MS, TimeUnit.MILLISECONDS)) {
                if (cancelled()) throw SecretProviderException(Kind.CANCELLED, "Cancelled")
                ProgressManager.checkCanceled()
                if (System.nanoTime() > deadline) throw SecretProviderException(Kind.NETWORK, "The Bitwarden CLI did not answer in time (bw $what)")
            }
            val out = stdout.text()
            val exit = process.exitValue()
            if (exit != 0) {
                LOG.debug("bw $what exited with $exit")
                val failure = failure(stderr.text().ifBlank { out }, what)
                // bw forgot or rejected the session: it is no use any more
                if (failure.kind == Kind.AUTH_REQUIRED && session != null) CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
                throw failure
            }
            if (stdout.truncated) throw SecretProviderException(Kind.SERVER, "The Bitwarden CLI's answer to bw $what is too large")
            return out
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SecretProviderException(Kind.CANCELLED, "Cancelled", e)
        } catch (e: ProcessCanceledException) {
            throw e
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    /** The `bw` binary: the connection's, else found on PATH or in the usual install locations. */
    fun executable(): Path = executableOrNull() ?: throw SecretProviderException(
        Kind.CONFIGURATION,
        connection.option(BitwardenAuthMethods.OPTION_BW_PATH)?.let { "The Bitwarden CLI was not found at '$it'; enter its full (absolute) path in the connection's settings. $INSTALL_HINT" }
            ?: "The Bitwarden CLI (bw) was not found. $INSTALL_HINT",
    )

    private fun executableOrNull(): Path? {
        connection.option(BitwardenAuthMethods.OPTION_BW_PATH)?.let { configured ->
            return CliLookup.configured(configured)
        }
        return findOnPath()
    }

    private fun json(text: String): JsonElement = try {
        if (text.isBlank()) JsonNull.INSTANCE else JsonParser.parseString(text)
    } catch (e: Exception) {
        throw SecretProviderException(Kind.SERVER, "The Bitwarden CLI sent an unexpected answer (not JSON)", e)
    }

    private fun objects(element: JsonElement): List<JsonObject> =
        element.takeIf { it.isJsonArray }?.asJsonArray?.filter { it.isJsonObject }?.map { it.asJsonObject }.orEmpty()

    /** An item as `bw list items` / `bw get item` print it (decrypted) as a [BwCipher]. */
    private fun cipher(o: JsonObject): BwCipher {
        val login = o.objOrNull("login")
        return BwCipher(
            id = o.str("id").orEmpty(),
            organizationId = o.str("organizationId")?.takeIf { it.isNotEmpty() },
            folderId = o.str("folderId")?.takeIf { it.isNotEmpty() },
            collectionIds = o.ci("collectionIds")?.takeIf { it.isJsonArray }?.asJsonArray?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString }.orEmpty(),
            type = o.int("type") ?: 0,
            name = o.str("name").orEmpty(),
            notes = o.str("notes"),
            login = login?.let { l ->
                BwLogin(
                    username = l.str("username"),
                    password = l.str("password"),
                    totp = l.str("totp"),
                    uris = l.ci("uris")?.takeIf { it.isJsonArray }?.asJsonArray?.mapNotNull { u -> u.takeIf { it.isJsonObject }?.asJsonObject?.str("uri") }.orEmpty(),
                )
            },
            fields = objects(o.ci("fields") ?: JsonNull.INSTANCE).map { f -> BwField(f.str("name").orEmpty(), f.str("value"), f.int("type") ?: BwField.TEXT) },
            revisionDate = o.str("revisionDate"),
            viewPassword = o.ci("viewPassword")?.takeIf { it.isJsonPrimitive }?.asBoolean ?: true,
        )
    }

    /**
     * A change to the item's JSON as `bw get item` printed it (plain values): only the touched members change, and `bw edit item`
     * encrypts and saves it. `bw` itself moves a replaced password into the history and computes URI checksums, so this
     * doesn't (it would double them).
     */
    private class CliItemEdit(val json: JsonObject, override val item: BwCipher) : BwItemEdit {
        private fun text(value: String?): JsonElement = value?.takeIf { it.isNotEmpty() }?.let(::JsonPrimitive) ?: JsonNull.INSTANCE

        private fun login(builtin: BwBuiltin): JsonObject {
            if (item.type != BwCipher.LOGIN) {
                throw SecretProviderException(Kind.CONFIGURATION, "\"${item.name}\" isn't a login item, so it has no ${builtin.key}; add a custom field instead")
            }
            return json.objOrNull("login") ?: JsonObject().also { json.add("login", it) }
        }

        override fun setBuiltin(builtin: BwBuiltin, value: String?) {
            val plain = value?.takeIf { it.isNotEmpty() }
            when (builtin) {
                BwBuiltin.NOTES -> json.add("notes", text(plain))
                BwBuiltin.USERNAME -> login(builtin).add("username", text(plain))
                BwBuiltin.PASSWORD -> login(builtin).add("password", text(plain))
                BwBuiltin.TOTP -> login(builtin).add("totp", text(plain))
                BwBuiltin.URI -> {
                    val login = login(builtin)
                    val uris = login.ci("uris")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray().also { login.add("uris", it) }
                    when {
                        plain == null -> if (uris.size() > 0) uris.remove(0)
                        uris.size() == 0 -> uris.add(JsonObject().apply { add("match", JsonNull.INSTANCE) })
                    }
                    if (plain != null) uris[0].asJsonObject.addProperty("uri", plain)
                }
            }
        }

        private fun fields(): JsonArray = json.ci("fields")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray().also { json.add("fields", it) }

        override fun addField(name: String, value: String, type: Int) {
            fields().add(JsonObject().apply {
                addProperty("name", name)
                addProperty("value", value)
                addProperty("type", type)
                add("linkedId", JsonNull.INSTANCE)
            })
        }

        override fun setFieldValue(index: Int, value: String) = fields()[index].asJsonObject.addProperty("value", value)

        override fun renameField(index: Int, name: String) = fields()[index].asJsonObject.addProperty("name", name)

        override fun removeField(index: Int) {
            fields().remove(index)
        }
    }

    /** Reads a stream to the end on its own thread (stdout and stderr together, so `bw` never blocks on a full pipe). */
    private class Drain(stream: InputStream, private val limit: Int) {
        private val buffer = ByteArrayOutputStream()

        @Volatile
        var truncated = false
            private set

        private val thread = Thread({
            try {
                stream.use { input ->
                    val chunk = ByteArray(8192)
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) break
                        synchronized(buffer) {
                            if (buffer.size() + n <= limit) buffer.write(chunk, 0, n) else truncated = true
                        }
                    }
                }
            } catch (_: IOException) {
                // the process was killed
            }
        }, "EnvBridge bw reader").apply { isDaemon = true; start() }

        fun text(): String {
            thread.join(DRAIN_JOIN_MS)
            return synchronized(buffer) { buffer.toString(StandardCharsets.UTF_8) }
        }
    }

    companion object {
        private val LOG = logger<BitwardenCli>()
        private val random = SecureRandom()
        private val pool = Executors.newCachedThreadPool { r -> Thread(r, "EnvBridge bw list").apply { isDaemon = true } }

        private const val TWO_FACTOR_AUTHENTICATOR = 0
        private const val TWO_FACTOR_EMAIL = 1
        private const val CODE_REQUIRED = "Code is required"
        private const val MAX_PASSWORD_ATTEMPTS = 3

        const val TIMEOUT_MS = 120_000L
        const val SSO_TIMEOUT_MS = 300_000L // the user signs in at their identity provider
        private const val LIST_TIMEOUT_MS = 180_000L
        private const val POLL_MS = 50L
        private const val DRAIN_JOIN_MS = 5_000L
        private const val MAX_OUTPUT_BYTES = 64 * 1024 * 1024
        private const val MAX_ERROR_BYTES = 64 * 1024
        private const val MAX_MESSAGE = 300

        const val INSTALL_HINT = "Install it (https://bitwarden.com/help/cli/, e.g. npm install -g @bitwarden/cli) or enter its path in the connection's settings."

        /** Where the connections' `bw` directories go instead of the IDE's system directory (tests). */
        @Volatile
        var appDataRoot: Path? = null

        /** Variables set on (or, when null, removed from) every `bw` process (tests: a CA certificate, no proxy). */
        @Volatile
        var environmentOverrides: Map<String, String?> = emptyMap()

        /** Overrides every timeout (tests). */
        @Volatile
        var timeoutOverrideMs: Long? = null

        private fun methodName(method: Int) = if (method == TWO_FACTOR_EMAIL) "Email" else "Authenticator app"

        /**
         * A name, ID, email or code as `bw`'s positional argument. One starting with `-` would be read as an option (a reference
         * comes from the repository, so it isn't trusted); Bitwarden IDs never start with one.
         */
        fun positional(value: String): String {
            if (value.startsWith("-")) throw SecretProviderException(Kind.CONFIGURATION, "\"$value\" can't be passed to the Bitwarden CLI (it starts with \"-\")")
            return value
        }

        /**
         * Where to look for `bw`: the absolute directories of [path] (never relative ones, nor a project's `node_modules/.bin`;
         * see [CliLookup]), then the usual install locations (npm's global bin, Homebrew, snap, Chocolatey / Scoop / winget).
         */
        fun candidates(path: String? = System.getenv("PATH")): List<Path> {
            val home = System.getProperty("user.home").orEmpty()
            val windows = System.getProperty("os.name").orEmpty().startsWith("Windows", ignoreCase = true)
            val names = if (windows) listOf("bw.exe", "bw.cmd") else listOf("bw")
            val fromPath = CliLookup.onPath(names, path)
            val usual = if (windows) {
                listOfNotNull(
                    System.getenv("APPDATA")?.let { Path.of(it, "npm", "bw.cmd") },
                    System.getenv("LOCALAPPDATA")?.let { Path.of(it, "Microsoft", "WinGet", "Links", "bw.exe") },
                    System.getenv("ProgramData")?.let { Path.of(it, "chocolatey", "bin", "bw.exe") },
                    Path.of(home, "scoop", "shims", "bw.exe"),
                )
            } else {
                listOf("/opt/homebrew/bin/bw", "/usr/local/bin/bw", "/usr/bin/bw", "/snap/bin/bw", "$home/.npm-global/bin/bw", "$home/.local/bin/bw", "$home/bin/bw")
                    .mapNotNull { runCatching { Path.of(it) }.getOrNull() }
            }
            return (fromPath + usual).distinct()
        }

        fun findOnPath(): Path? = candidates().firstOrNull { Files.isRegularFile(it) && Files.isExecutable(it) }

        /**
         * Maps what `bw` printed on failure to an exception. Stack traces and `bw`'s notes about the server configuration are
         * left out; the rest is shown on one line, shortened. `bw` doesn't print passwords or secret values in its errors.
         */
        fun failure(stderr: String, what: String): SecretProviderException {
            val text = stderr.lineSequence().map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("at ") && "ServerConfig" !in it && !it.startsWith("Message:") && !it.startsWith("response:") }
                .filter { !it.matches(Regex("""^[{}\[\](),]*$""")) && !it.contains(Regex("""^(message|validationErrors|statusCode|errno|code|type):""")) }
                .joinToString(" ")
                .take(MAX_MESSAGE)
            val lower = text.lowercase()
            val kind = when {
                listOf("vault is locked", "you are not logged in", "not logged in", "invalid master password", "decryption operation failed",
                    "username or password is incorrect", "invalid_grant", "invalid_client", "session key is invalid", "unauthorized").any { it in lower } -> Kind.AUTH_REQUIRED
                "code is required" in lower -> Kind.AUTH_REQUIRED
                "out of date" in lower -> Kind.CONFIGURATION
                listOf("not found").any { it in lower } -> Kind.NOT_FOUND
                listOf("more than one result").any { it in lower } -> Kind.CONFIGURATION
                listOf("insecure url", "must use https").any { it in lower } -> Kind.CONFIGURATION
                listOf("econnrefused", "enotfound", "etimedout", "econnreset", "fetcherror", "network", "self-signed", "self signed", "certificate").any { it in lower } -> Kind.NETWORK
                listOf("forbidden", "permission", "not authorized").any { it in lower } -> Kind.FORBIDDEN
                else -> Kind.SERVER
            }
            val detail = text.ifEmpty { "no details" }
            val hint = when {
                "out of date" in lower -> " (the item changed in Bitwarden since it was read; refresh and try again)"
                "insecure url" in lower || "must use https" in lower -> " (the Bitwarden CLI needs an https:// server address)"
                "self-signed" in lower || "self signed" in lower || "certificate" in lower ->
                    " (for a server with its own certificate authority, start the IDE with NODE_EXTRA_CA_CERTS pointing to its certificate)"
                else -> ""
            }
            return SecretProviderException(kind, "Bitwarden CLI (bw $what): $detail$hint")
        }
    }
}
