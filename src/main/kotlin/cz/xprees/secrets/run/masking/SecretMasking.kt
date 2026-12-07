package cz.xprees.secrets.run.masking

import com.intellij.execution.ExecutionListener
import com.intellij.execution.filters.ConsoleInputFilterProvider
import com.intellij.execution.filters.InputFilter
import com.intellij.execution.process.ProcessHandler
import com.intellij.execution.process.ProcessOutputTypes
import com.intellij.execution.runners.ExecutionEnvironment
import com.intellij.execution.ui.ConsoleViewContentType
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.Pair
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.SecretsProgramRunner
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap

/**
 * The secret values handed to processes that are still running in this project. Run and Debug consoles replace them with
 * a mask while their process runs. Values shorter than [MIN_LENGTH] are not masked (they would hide ordinary output such as
 * `true` or `8080`).
 *
 * Masking is best effort: a console filter sees one output chunk at a time, so it can't catch a value split across chunks,
 * a value printed in an encoding [variants] doesn't cover (base64, hex, ...), or a console log already saved to a file. Each
 * line of a multi-line value (a PEM key) is masked on its own, and so are the JSON-escaped and URL-encoded forms of a value.
 */
@Service(Service.Level.PROJECT)
class SecretMaskingService {
    private val active = ConcurrentHashMap<ProcessHandler, Set<String>>()

    /** Lines EnvBridge itself printed into a running process's console (the launch summary): never masked. */
    private val ownLines = ConcurrentHashMap<ProcessHandler, Set<String>>()

    fun register(handler: ProcessHandler, values: Set<String>) {
        val maskable = values.filter { it.length >= MIN_LENGTH }.flatMap(::variants).filter { it.length >= MIN_LENGTH }.toSet()
        if (maskable.isNotEmpty()) active[handler] = maskable
    }

    fun unregister(handler: ProcessHandler) {
        active.remove(handler)
        ownLines.remove(handler)
    }

    /**
     * A process EnvBridge resolved secrets for started: its [values] are masked from now on, and its launch [summary] (names
     * of variables, environments and folders, never values) is printed to its console, exempt from masking: an environment
     * named like a secret's value (`APP_MODE=prod`) must not turn `[prod:/db]` into a mask.
     */
    fun started(handler: ProcessHandler, values: Set<String>?, summary: String?) {
        values?.let { register(handler, it) }
        summary ?: return
        ownLines.merge(handler, summary.lines().filter(String::isNotBlank).toSet(), Set<String>::plus)
        handler.notifyTextAvailable("$summary\n", ProcessOutputTypes.SYSTEM)
    }

    /** Longest first, so a value containing another is masked as a whole. */
    fun values(): List<String> = active.values.flatten().distinct().sortedByDescending { it.length }

    /**
     * [text] with every active secret value replaced by the mask, or null when it contains none. Lines EnvBridge printed itself
     * (see [started]) are left as they are; every other line is masked as before.
     */
    fun mask(text: String): String? {
        val values = values()
        if (values.none { text.contains(it) }) return null
        val own = ownLines.values.flatten().toSet()
        var changed = false
        fun maskPart(part: String): String {
            var masked = part
            for (value in values) {
                if (masked.contains(value)) {
                    masked = masked.replace(value, SecretValue.MASK)
                    changed = true
                }
            }
            return masked
        }
        if (own.isEmpty()) return maskPart(text).takeIf { changed }
        // EnvBridge's own lines are kept, also when they come with others; the text between them is masked as a whole (a
        // multi-line value stays masked)
        val result = StringBuilder()
        val pending = StringBuilder()
        for (line in LINE_BREAK.split(text)) {
            if (line.trimEnd('\n', '\r') in own) {
                result.append(maskPart(pending.toString())).append(line)
                pending.clear()
            } else {
                pending.append(line)
            }
        }
        result.append(maskPart(pending.toString()))
        return if (changed) result.toString() else null
    }

    companion object {
        const val MIN_LENGTH = 4

        /** Splits after each line break, so joining the parts gives the text back. */
        private val LINE_BREAK = Regex("(?<=\n)")

        fun getInstance(project: Project): SecretMaskingService = project.service()

        /**
         * The forms of [value] a console may show: the value itself, each line of a multi-line value (a console gets output
         * line by line, so a whole PEM key never arrives in one chunk), and its JSON-escaped and URL-encoded forms. Callers
         * drop the forms shorter than [MIN_LENGTH]; identical forms collapse in the set.
         */
        fun variants(value: String): Set<String> = buildSet {
            add(value)
            if (value.contains('\n') || value.contains('\r')) {
                value.split('\n').map { it.trimEnd('\r') }.filterTo(this) { it.trim().length >= MIN_LENGTH }
            }
            add(jsonEscaped(value))
            val urlEncoded = URLEncoder.encode(value, StandardCharsets.UTF_8)
            add(urlEncoded)
            add(urlEncoded.replace("+", "%20"))
        }

        private fun jsonEscaped(value: String): String = buildString {
            for (c in value) {
                when (c) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(c)
                }
            }
        }
    }
}

/** Tracks the launches this plugin resolved secrets for (their environment carries the values). */
class SecretMaskingExecutionListener(private val project: Project) : ExecutionListener {
    /** Fired before `startNotify()`: the values are masked from the process's first line of output on. */
    override fun processStarting(executorId: String, env: ExecutionEnvironment, handler: ProcessHandler) {
        env.getUserData(SecretsProgramRunner.SECRET_VALUES)?.let { SecretMaskingService.getInstance(project).register(handler, it) }
    }

    override fun processStarted(executorId: String, env: ExecutionEnvironment, handler: ProcessHandler) {
        // The summary lets the user see what the process got (and from where) without opening anything; it isn't masked.
        // The values are already registered (processStarting); registering them again changes nothing
        SecretMaskingService.getInstance(project).started(
            handler,
            env.getUserData(SecretsProgramRunner.SECRET_VALUES),
            env.getUserData(SecretsProgramRunner.LAUNCH_SUMMARY),
        )
    }

    override fun processTerminated(executorId: String, env: ExecutionEnvironment, handler: ProcessHandler, exitCode: Int) {
        SecretMaskingService.getInstance(project).unregister(handler)
    }
}

/** Masks secret values in Run, Debug and other consoles of the project (when enabled in the settings). */
class SecretMaskingFilterProvider : ConsoleInputFilterProvider {
    override fun getDefaultFilters(project: Project): Array<InputFilter> = arrayOf(
        InputFilter { text, contentType ->
            if (!SecretsAppSettings.getInstance().state.maskConsoleOutput) return@InputFilter null
            SecretMaskingService.getInstance(project).mask(text)?.let { listOf(Pair.create(it, contentType as ConsoleViewContentType)) }
        },
    )
}
