package cz.xprees.secrets.cloudflare.wrangler

import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.SystemInfo
import com.intellij.util.EnvironmentUtil
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.cloudflare.CloudflareHttp
import cz.xprees.secrets.cloudflare.CloudflareSync
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.resolve.ProdGuard
import cz.xprees.secrets.core.resolve.ProjectTrust
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/**
 * *Seed Local Secrets Store…*: gives the `secrets_store_secrets` bindings of a Wrangler environment values in Miniflare's local
 * Secrets Store, which is what `wrangler dev` reads for them (production store secrets can't be read locally, and Cloudflare
 * never returns their values anyway). The values come from the project's bound environment ([LocalDevSource]): the key named
 * like the binding's `secret_name`.
 *
 * Done with the project's own Wrangler (`node_modules/.bin/wrangler`), as Cloudflare documents it: `wrangler secrets-store secret
 * create <store_id> --name=<secret_name> --scopes=workers --config=<file>` **without `--remote`** (local is Wrangler's default),
 * run in the Wrangler file's directory. The value goes on **stdin** (Wrangler reads it from there when stdin isn't a terminal),
 * never on the command line; the store ID and name are checked against strict patterns first, since they come from the project's
 * file. Wrangler's local `create` overwrites a secret of the same name (Miniflare keeps them in a local KV namespace by name), so
 * seeding again updates the value. The local store is unencrypted in `.wrangler/state` (Cloudflare's own warning), which is
 * offered to `.gitignore`.
 */
object LocalSecretsStoreSeed {
    private val STORE_ID = Regex("^[A-Za-z0-9]{1,64}$")

    /** Wrangler's rule for secret names (`[A-z0-9-_]+`), without the punctuation `A-z` lets in. */
    private val SECRET_NAME = Regex("^[A-Za-z0-9_][A-Za-z0-9_-]{0,254}$")

    private const val MAX_VALUE_BYTES = 65536
    private const val TIMEOUT_MS = 120_000L
    private const val MAX_OUTPUT = 64 * 1024

    /** One binding to seed: its store and secret name; [problem] says why it can't be (never ticked then). */
    data class Row(val binding: String, val storeId: String, val secretName: String, val selected: Boolean, val problem: String? = null) {
        val enabled: Boolean get() = problem == null
    }

    /** The rows for [bindings] (one per store and secret name), each read from the [source] key named like its secret. */
    fun rows(bindings: List<WranglerModel.StoreBinding>, source: List<CloudflareSync.SourceKey>): List<Row> {
        val keys = source.associateBy { it.key }
        return bindings.distinctBy { it.storeId?.value to it.secretName?.value }.map { binding ->
            val storeId = binding.storeId?.value?.trim().orEmpty()
            val name = binding.secretName?.value?.trim().orEmpty()
            val problem = when {
                storeId.isEmpty() || name.isEmpty() -> SecretsBundle.message("seed.row.incomplete")
                !STORE_ID.matches(storeId) -> SecretsBundle.message("seed.row.store.id")
                !SECRET_NAME.matches(name) -> SecretsBundle.message("seed.row.name")
                keys[name] == null -> SecretsBundle.message("devvars.row.not.in.source")
                else -> keys.getValue(name).problem
            }
            Row(binding.binding?.value.orEmpty(), storeId, name, selected = problem == null, problem = problem)
        }
    }

    /** The project's Wrangler: `node_modules/.bin/wrangler` (`.cmd` on Windows) in [configDir] or a parent up to [stop]. */
    fun wranglerExecutable(configDir: Path, stop: Path?): Path? {
        val name = if (SystemInfo.isWindows) "wrangler.cmd" else "wrangler"
        var dir: Path? = configDir.toAbsolutePath().normalize()
        while (dir != null) {
            val candidate = dir.resolve("node_modules").resolve(".bin").resolve(name)
            if (Files.isRegularFile(candidate)) return candidate
            if (stop != null && dir == stop.toAbsolutePath().normalize()) break
            dir = dir.parent
        }
        return null
    }

    /** The command for one row: names and flags only, never a value (that goes on stdin). */
    fun command(wrangler: Path, config: Path, row: Row): List<String> {
        require(STORE_ID.matches(row.storeId) && SECRET_NAME.matches(row.secretName)) { "unchecked binding" }
        return listOf(
            wrangler.toString(), "secrets-store", "secret", "create", row.storeId,
            "--name=${row.secretName}", "--scopes=workers", "--config=${config.fileName}",
        )
    }

    /** Runs one command in [directory] with [input] on stdin: its exit code and output (stdout and stderr, capped). */
    fun interface Runner {
        fun run(command: List<String>, directory: Path, input: String): Pair<Int, String>
    }

    /** What a seeding did; [refused] when nothing ran. [failed]: secret name -> why (never a value). */
    data class Report(val written: List<String> = emptyList(), val failed: Map<String, String> = emptyMap(), val refused: String? = null)

    /** Why [value] can't be seeded, or null. */
    fun valueProblem(value: SecretValue): String? {
        val text = value.reveal()
        return when {
            text.isEmpty() -> SecretsBundle.message("seed.value.empty")
            text.toByteArray(StandardCharsets.UTF_8).size > MAX_VALUE_BYTES -> SecretsBundle.message("seed.value.large")
            // Wrangler trims what it reads from stdin
            text != text.trimEnd() -> SecretsBundle.message("seed.value.whitespace")
            else -> null
        }
    }

    /**
     * Seeds the ticked [rows] for the Wrangler file [config]. [confirmProduction] asks when the source is a production
     * environment. Blocks while Wrangler runs (call under a progress, off the EDT, except in tests).
     */
    fun run(
        project: Project,
        config: Path,
        rows: List<Row>,
        source: LocalDevSource,
        confirmProduction: () -> Boolean,
        readValues: (Set<String>) -> Map<String, SecretValue> = { source.source.values(it) },
        runner: Runner = ProcessRunner,
    ): Report {
        val chosen = rows.filter { it.selected && it.enabled }
        if (chosen.isEmpty()) return Report(refused = SecretsBundle.message("devvars.nothing.selected"))
        // Wrangler is the project's own code: only in a project the user trusts
        if (!ProjectTrust.isTrusted(project)) return Report(refused = SecretsBundle.message("seed.untrusted"))
        val wrangler = wranglerExecutable(config.parent, project.basePath?.let { Path.of(it) })
            ?: return Report(refused = SecretsBundle.message("seed.no.wrangler"))
        if (ProdGuard.needsConfirmation(project, source.scope.environment) && !confirmProduction()) return Report(refused = SecretsBundle.message("devvars.cancelled"))
        val values = try {
            readValues(chosen.map { it.secretName }.toSet())
        } catch (e: SecretProviderException) {
            return Report(refused = SecretsBundle.message("devvars.read.failed", source.label, e.message.orEmpty()))
        }
        val written = mutableListOf<String>()
        val failed = LinkedHashMap<String, String>()
        for (row in chosen) {
            ProgressManager.checkCanceled()
            val value = values[row.secretName]
            val problem = if (value == null) SecretsBundle.message("devvars.row.gone", source.label) else valueProblem(value)
            if (problem != null) {
                failed[row.secretName] = problem
                continue
            }
            val text = value!!.reveal()
            val (exit, output) = try {
                runner.run(command(wrangler, config, row), config.parent, text)
            } catch (e: IOException) {
                failed[row.secretName] = SecretsBundle.message("seed.run.failed", e.javaClass.simpleName)
                continue
            }
            if (exit == 0) written += row.secretName else failed[row.secretName] = SecretsBundle.message("seed.exit", exit, summary(output, values.values))
        }
        return Report(written, failed)
    }

    /** The end of Wrangler's output for a failure message: escape sequences out, every value of this seeding masked, short. */
    private fun summary(output: String, values: Collection<SecretValue>): String {
        val plain = output.replace(Regex("\u001B\\[[0-9;?]*[A-Za-z]"), "").lines().map { it.trim() }.filter { it.isNotEmpty() }.takeLast(3).joinToString(" ")
        return CloudflareHttp.redacted(plain, values.map { it.reveal() }).take(300)
    }

    /** Runs Wrangler with the IDE's shell environment (so `node` is found), metrics off; stdin gets the value and is closed. */
    object ProcessRunner : Runner {
        override fun run(command: List<String>, directory: Path, input: String): Pair<Int, String> {
            val builder = ProcessBuilder(command).directory(directory.toFile()).redirectErrorStream(true)
            builder.environment().apply {
                clear()
                putAll(EnvironmentUtil.getEnvironmentMap())
                put("WRANGLER_SEND_METRICS", "false")
            }
            val process = builder.start()
            try {
                val output = ByteArrayOutputStream()
                val reader = Thread({
                    runCatching {
                        process.inputStream.use { stream ->
                            val buffer = ByteArray(8192)
                            while (true) {
                                val n = stream.read(buffer)
                                if (n < 0) break
                                if (output.size() < MAX_OUTPUT) output.write(buffer, 0, minOf(n, MAX_OUTPUT - output.size()))
                            }
                        }
                    }
                }, "EnvBridge wrangler output").apply { isDaemon = true; start() }
                Thread({
                    try {
                        process.outputStream.use { it.write(input.toByteArray(StandardCharsets.UTF_8)) }
                    } catch (_: IOException) {
                        // the process ended or was killed
                    }
                }, "EnvBridge wrangler input").apply { isDaemon = true; start() }
                val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS)
                while (!process.waitFor(200, TimeUnit.MILLISECONDS)) {
                    ProgressManager.checkCanceled()
                    if (System.nanoTime() > deadline) throw IOException("Wrangler did not finish in time")
                }
                reader.join(2000)
                return process.exitValue() to output.toString(StandardCharsets.UTF_8)
            } finally {
                if (process.isAlive) process.destroyForcibly()
            }
        }
    }
}
