package cz.xprees.secrets.cloudflare

import com.google.gson.JsonParser
import com.intellij.openapi.application.PathManager
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.progress.ProcessCanceledException
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.util.SystemInfo
import com.intellij.util.EnvironmentUtil
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.provider.SignInInteraction
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * The Wrangler CLI, run for the *Wrangler login* sign-in method: `wrangler auth token --json` (Wrangler 4.57.0+) prints the
 * OAuth access token of the user's `wrangler login` session, refreshing it first when it has expired; `wrangler login` opens
 * the system browser for Cloudflare's OAuth consent; `wrangler logout` revokes that session.
 *
 * Which Wrangler: the path set in the connection, else a `wrangler` found on the IDE's shell PATH or in the usual global install
 * directories. Never a project's `node_modules/.bin/wrangler` (sign-in is application-wide, and a repository must not choose the
 * program that is handed the user's Cloudflare login), and never `npx` (it could download and run a package).
 *
 * Security: no shell; argv is fixed (`auth token --json`, `login`, `logout`); stdin is closed at once; the process runs in an
 * empty directory of EnvBridge's own (Wrangler picks auth profiles and `.env` files by directory), with the IDE's shell
 * environment minus every variable that would make Wrangler use other credentials (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_API_KEY`,
 * `CLOUDFLARE_EMAIL` and their `CF_` forms) or write its output to a file; stdout is read fully up to [MAX_OUTPUT_BYTES], parsed
 * in memory as untrusted input and never logged or shown; error texts are Wrangler's last stderr lines, escape sequences and
 * anything token-like masked out.
 */
class WranglerCli(private val configuredPath: String?) {

    /** Wrangler isn't logged in (or its session couldn't be refreshed): `wrangler login` would help. */
    class NotLoggedIn(message: String) : SecretProviderException(Kind.AUTH_REQUIRED, message)

    /** The current OAuth access token (`wrangler auth token --json`), checked; never log it. */
    fun token(cancelled: () -> Boolean = { false }): String {
        val (exit, out, err) = run(listOf("auth", "token", "--json"), tokenTimeoutMs, cancelled)
        if (exit != 0) throw failure(err, "auth token")
        return parseToken(out)
    }

    /** `wrangler login`: Wrangler opens the browser and waits (up to 2 minutes, its own limit) for the user's consent. */
    fun login(cancelled: () -> Boolean) {
        val (exit, _, err) = run(listOf("login"), loginTimeoutMs, cancelled)
        if (exit != 0) throw failure(err, "login")
    }

    /** `wrangler logout`: revokes the user's `wrangler login` session and deletes Wrangler's stored credentials. */
    fun logout() {
        val (exit, _, err) = run(listOf("logout"), tokenTimeoutMs) { false }
        if (exit != 0) throw failure(err, "logout")
    }

    private data class Result(val exit: Int, val stdout: String, val stderr: String)

    private fun run(args: List<String>, timeoutMs: Long, cancelled: () -> Boolean): Result {
        val executable = executable()
        val directory = workingDirectory()
        val builder = ProcessBuilder(listOf(executable.toString()) + args).directory(directory.toFile())
        builder.environment().apply {
            clear()
            putAll(environment())
        }
        val process = try {
            builder.start()
        } catch (e: IOException) {
            throw SecretProviderException(Kind.CONFIGURATION, "Cannot run Wrangler ($executable): ${e.message ?: e.javaClass.simpleName}", e)
        }
        val what = args.first()
        try {
            val stdout = Drain(process.inputStream, MAX_OUTPUT_BYTES)
            val stderr = Drain(process.errorStream, MAX_ERROR_BYTES)
            process.outputStream.close()
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            while (!process.waitFor(POLL_MS, TimeUnit.MILLISECONDS)) {
                if (cancelled()) throw SecretProviderException(Kind.CANCELLED, "Cancelled")
                ProgressManager.checkCanceled()
                if (System.nanoTime() > deadline) {
                    throw SecretProviderException(Kind.AUTH_REQUIRED, "Wrangler did not finish in time (wrangler ${args.joinToString(" ")})")
                }
            }
            val out = stdout.text()
            if (stdout.truncated) throw SecretProviderException(Kind.SERVER, "Wrangler's answer to wrangler $what is too large; refused")
            return Result(process.exitValue(), out, stderr.text()).also { if (it.exit != 0) LOG.debug("wrangler $what exited with ${it.exit}") }
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SecretProviderException(Kind.CANCELLED, "Cancelled", e)
        } catch (e: ProcessCanceledException) {
            throw e
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    /** The `wrangler` to run: the configured one, else one on the shell PATH or in a usual global install directory. */
    fun executable(): Path {
        configuredPath?.takeIf { it.isNotBlank() }?.let { configured ->
            val path = runCatching { Path.of(configured.trim()) }.getOrNull()
            if (path == null || !path.isAbsolute || !Files.isRegularFile(path)) {
                throw SecretProviderException(Kind.CONFIGURATION, "Wrangler was not found at '$configured'; enter the full path in the connection's settings. $INSTALL_HINT")
            }
            return path
        }
        return candidates(environment()["PATH"]).firstOrNull { Files.isRegularFile(it) && (SystemInfo.isWindows || Files.isExecutable(it)) }
            ?: throw SecretProviderException(Kind.CONFIGURATION, "Wrangler (wrangler) was not found. $INSTALL_HINT")
    }

    /** Reads a stream to the end on its own thread, so Wrangler never blocks on a full pipe; keeps at most [limit] bytes. */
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
                        synchronized(buffer) { if (buffer.size() + n <= limit) buffer.write(chunk, 0, n) else truncated = true }
                    }
                }
            } catch (_: IOException) {
                // the process was killed
            }
        }, "EnvBridge wrangler reader").apply { isDaemon = true; start() }

        fun text(): String {
            thread.join(DRAIN_JOIN_MS)
            return synchronized(buffer) { buffer.toString(StandardCharsets.UTF_8) }
        }
    }

    companion object {
        private val LOG = logger<WranglerCli>()

        /** Variables that would make Wrangler use other credentials than the `wrangler login` session, or copy output to a file. */
        val REMOVED = setOf(
            "CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY", "CF_API_KEY", "CLOUDFLARE_EMAIL", "CF_EMAIL",
            "WRANGLER_OUTPUT_FILE_PATH", "WRANGLER_OUTPUT_FILE_DIRECTORY", "WRANGLER_LOG",
        )

        const val MIN_VERSION = "4.57.0"
        const val INSTALL_HINT = "Install Wrangler $MIN_VERSION or later globally (npm install -g wrangler) or enter its path in the connection's settings."

        private const val POLL_MS = 50L
        private const val DRAIN_JOIN_MS = 5_000L
        const val MAX_OUTPUT_BYTES = 64 * 1024
        private const val MAX_ERROR_BYTES = 64 * 1024
        private const val MAX_MESSAGE = 300

        /** An OAuth access token as Wrangler stores it (`cfoat_…` today): token characters only, of a sane length. */
        private val TOKEN = Regex("^[A-Za-z0-9._~+/=-]{16,4096}$")

        /** Token-like words masked out of error texts. */
        private val TOKEN_LIKE = Regex("""cfoat_[A-Za-z0-9._~+/=-]*|[A-Za-z0-9._~+/=-]{40,}""")

        private val ESCAPES = Regex("\u001B\\[[0-9;?]*[A-Za-z]")

        /** How long `auth token` and `logout` may take (a refresh goes over the network). */
        @Volatile
        var tokenTimeoutMs: Long = 60_000L

        /** How long `login` may take (Wrangler itself gives up after 2 minutes). */
        @Volatile
        var loginTimeoutMs: Long = 180_000L

        /** The environment Wrangler starts from (tests replace it): the IDE's shell environment, so `node` is found. */
        @Volatile
        var baseEnvironment: () -> Map<String, String> = { EnvironmentUtil.getEnvironmentMap() }

        /** The empty directory Wrangler runs in (tests replace it). */
        @Volatile
        var workingDirectoryOverride: Path? = null

        fun environment(): Map<String, String> =
            baseEnvironment().filterKeys { it !in REMOVED } + mapOf("WRANGLER_SEND_METRICS" to "false", "NO_COLOR" to "1")

        private fun workingDirectory(): Path {
            val dir = workingDirectoryOverride ?: Path.of(PathManager.getSystemPath(), "envbridge-wrangler")
            Files.createDirectories(dir)
            return dir
        }

        /**
         * Where to look for `wrangler`: the absolute directories of [path] (never relative ones, nor a `node_modules/.bin`
         * directory, which belongs to a project), then the usual global install directories.
         */
        fun candidates(path: String?): List<Path> {
            val home = System.getProperty("user.home").orEmpty()
            val names = if (SystemInfo.isWindows) listOf("wrangler.cmd", "wrangler.exe", "wrangler") else listOf("wrangler")
            val fromPath = path.orEmpty().split(File.pathSeparatorChar).filter { it.isNotBlank() }
                .mapNotNull { runCatching { Path.of(it.trim()) }.getOrNull() }
                .filter { it.isAbsolute && !it.normalize().toString().replace('\\', '/').contains("node_modules/.bin") }
            val usual = if (SystemInfo.isWindows) {
                listOfNotNull(System.getenv("APPDATA")?.let { Path.of(it, "npm") }, System.getenv("LOCALAPPDATA")?.let { Path.of(it, "pnpm") })
            } else {
                listOf(
                    "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "$home/.npm-global/bin", "$home/.local/bin", "$home/.volta/bin",
                    "$home/.bun/bin", "$home/Library/pnpm", "$home/.local/share/pnpm",
                ).mapNotNull { runCatching { Path.of(it) }.getOrNull() }
            }
            return (fromPath + usual).flatMap { dir -> names.map { dir.resolve(it) } }.distinct()
        }

        /**
         * The token in `wrangler auth token --json`'s output (`{"type": "oauth", "token": "…"}`), refused unless it is one
         * JSON object of an OAuth token in token characters. Error texts never repeat the output.
         */
        fun parseToken(stdout: String): String {
            val text = stdout.trim()
            val start = text.indexOf('{')
            val end = text.lastIndexOf('}')
            val parsed = if (start < 0 || end < start) null else runCatching { JsonParser.parseString(text.substring(start, end + 1)) }.getOrNull()
            val o = parsed?.takeIf { it.isJsonObject }?.asJsonObject
                ?: throw SecretProviderException(Kind.SERVER, "Wrangler sent an unexpected answer to wrangler auth token (not JSON); Wrangler $MIN_VERSION or later is needed")
            val type = o.get("type")?.takeIf { it.isJsonPrimitive }?.asString
            if (type != "oauth") {
                throw SecretProviderException(
                    Kind.CONFIGURATION,
                    "Wrangler isn't using a wrangler login session (credentials of type ${type?.take(20)?.filter { it.isLetterOrDigit() || it == '_' } ?: "unknown"}); " +
                        "use the API token sign-in method for API tokens",
                )
            }
            val token = o.get("token")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            if (token == null || !TOKEN.matches(token)) {
                throw SecretProviderException(Kind.SERVER, "Wrangler's answer to wrangler auth token holds no usable token; refused")
            }
            return token
        }

        /** Wrangler's error text, last lines, escape sequences and token-like words out, short. */
        fun summary(stderr: String): String = stderr.replace(ESCAPES, "").lines().map { it.trim().removePrefix("✘").trim() }
            .filter { it.isNotEmpty() }.takeLast(3).joinToString(" ").replace(TOKEN_LIKE, "****")
            .let { if (it.length > MAX_MESSAGE) it.take(MAX_MESSAGE) + "…" else it }.ifEmpty { "no details" }

        /** Classifies what Wrangler wrote to stderr. */
        fun failure(stderr: String, what: String): SecretProviderException {
            val text = summary(stderr)
            val lower = text.lowercase()
            return when {
                "not logged in" in lower || "could not be refreshed" in lower && "unreachable" !in lower && "could not be reached" !in lower ->
                    NotLoggedIn("Wrangler isn't logged in to Cloudflare ($text)")
                "could not be reached" in lower || "unreachable" in lower || "network" in lower ->
                    SecretProviderException(Kind.NETWORK, "Wrangler couldn't reach Cloudflare (wrangler $what): $text")
                "unknown argument" in lower || "unknown command" in lower || "not a wrangler command" in lower ->
                    SecretProviderException(Kind.CONFIGURATION, "This Wrangler can't do wrangler $what; Wrangler $MIN_VERSION or later is needed ($text)")
                else -> SecretProviderException(Kind.CONFIGURATION, "Wrangler failed (wrangler $what): $text")
            }
        }
    }
}

/**
 * The *Wrangler login* sign-in method: the API token is the OAuth access token of the user's `wrangler login` session, fetched with
 * [WranglerCli.token] when needed and kept **in memory only** for [TTL_MS] (or until Cloudflare refuses it: [renew] fetches a new
 * one, which Wrangler refreshes when it has expired). PasswordSafe holds only a "signed in" marker in the session slot (as the AWS
 * profile and 1Password desktop methods do), so nothing runs Wrangler in the background for a connection nobody signed in to.
 */
class WranglerLogin(private val connection: SecretConnection, private val cli: WranglerCli = WranglerCli(connection.option(CloudflareAuthMethods.OPTION_WRANGLER_PATH))) :
    CloudflareCredentials {

    private class Cached(val token: String, val at: Long) {
        override fun toString(): String = "Cached(at=$at)"
    }

    override fun hasCredentials(): Boolean = CredentialVault.get(connection.id, CredentialVault.SLOT_SESSION) != null

    override fun token(): String {
        if (!hasCredentials()) {
            throw SecretProviderException(Kind.AUTH_REQUIRED, "Connection '${connection.name}' isn't signed in; Sign In uses your wrangler login")
        }
        synchronized(lock()) {
            cache[connection.id]?.takeIf { clock() - it.at < TTL_MS }?.let { return it.token }
            return fetch()
        }
    }

    /**
     * A new token after Cloudflare refused [rejected]: the one another thread already fetched, else Wrangler's current one. A token
     * fetched less than [RENEW_AFTER_MS] ago isn't expired (the refusal is a missing permission), so Wrangler isn't asked again.
     */
    override fun renew(rejected: String): String? {
        if (!hasCredentials()) return null
        synchronized(lock()) {
            val cached = cache[connection.id]
            if (cached != null && cached.token != rejected && clock() - cached.at < TTL_MS) return cached.token
            if (cached != null && cached.token == rejected && clock() - cached.at < RENEW_AFTER_MS) return null
            cache.remove(connection.id)
            return fetch().takeIf { it != rejected }
        }
    }

    /**
     * Sign In: Wrangler's token, after `wrangler login` when Wrangler isn't logged in and the user agrees to run it (it opens the
     * browser; the wait can be cancelled).
     */
    override fun signInToken(interaction: SignInInteraction): String {
        interaction.status(SecretsBundle.message("auth.cloudflare.wrangler.checking"))
        cache.remove(connection.id)
        val token = try {
            cli.token(interaction::isCancelled)
        } catch (e: WranglerCli.NotLoggedIn) {
            val agreed = interaction.confirm(
                SecretsBundle.message("auth.cloudflare.wrangler.login.title"),
                SecretsBundle.message("auth.cloudflare.wrangler.login.message"),
                SecretsBundle.message("auth.cloudflare.wrangler.login.ok"),
            )
            if (!agreed) throw SecretProviderException(Kind.AUTH_REQUIRED, "${e.message}; run wrangler login, then Sign In again")
            interaction.status(SecretsBundle.message("auth.cloudflare.wrangler.login.waiting"))
            cli.login(interaction::isCancelled)
            interaction.status(SecretsBundle.message("auth.cloudflare.wrangler.checking"))
            cli.token(interaction::isCancelled)
        }
        cache[connection.id] = Cached(token, clock())
        return token
    }

    override fun signedIn() = CredentialVault.set(connection.id, CredentialVault.SLOT_SESSION, SIGNED_IN)

    /** Forgets the marker and the token in memory; Wrangler's own login stays (see [logout]). */
    override fun forget() {
        CredentialVault.remove(connection.id, CredentialVault.SLOT_SESSION)
        cache.remove(connection.id)
    }

    /** `wrangler logout`, only when the user asks for it after Sign Out (it ends their CLI's login too). */
    fun logout() {
        cache.remove(connection.id)
        cli.logout()
    }

    private fun fetch(): String {
        val token = cli.token()
        cache[connection.id] = Cached(token, clock())
        return token
    }

    private fun lock(): Any = locks.computeIfAbsent(connection.id) { Any() }

    companion object {
        const val SIGNED_IN = "wrangler-login"

        /** How long a fetched token is used before asking Wrangler again (Wrangler refreshes it when it expires). */
        const val TTL_MS = 5 * 60 * 1000L

        /** A refused token at least this old is worth replacing (younger ones were refused for a missing permission). */
        const val RENEW_AFTER_MS = 30 * 1000L

        private val cache = ConcurrentHashMap<String, Cached>()
        private val locks = ConcurrentHashMap<String, Any>()

        /** The clock (tests move it). */
        @Volatile
        var clock: () -> Long = System::currentTimeMillis

        /** Drops every token in memory (tests). */
        fun forgetAll() = cache.clear()
    }
}
