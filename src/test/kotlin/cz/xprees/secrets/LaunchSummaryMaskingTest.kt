package cz.xprees.secrets

import com.intellij.execution.executors.DefaultRunExecutor
import com.intellij.execution.process.NopProcessHandler
import com.intellij.execution.runners.ExecutionEnvironment
import cz.xprees.secrets.run.SecretsProgramRunner
import cz.xprees.secrets.run.masking.SecretMaskingExecutionListener
import com.intellij.execution.process.ProcessEvent
import com.intellij.execution.process.ProcessListener
import com.intellij.execution.ui.ConsoleViewContentType
import com.intellij.openapi.util.Key
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.masking.SecretMaskingFilterProvider
import cz.xprees.secrets.run.masking.SecretMaskingService
import org.assertj.core.api.Assertions.assertThat

/**
 * EnvBridge's own launch summary names environments and folders, never values: a secret whose value is the environment's
 * name (`APP_MODE=prod`) or `localhost` must not turn `[prod:/db]` into `[••••••:/db]`. Program output is masked as before.
 */
class LaunchSummaryMaskingTest : BasePlatformTestCase() {
    private val handler = NopProcessHandler()

    override fun tearDown() {
        try {
            SecretMaskingService.getInstance(project).unregister(handler)
        } finally {
            super.tearDown()
        }
    }

    fun `test the launch summary is not masked, program output still is`() {
        val saved = SecretsAppSettings.getInstance().state.maskConsoleOutput
        SecretsAppSettings.getInstance().state.maskConsoleOutput = true
        try {
            val printed = StringBuilder()
            handler.addProcessListener(object : ProcessListener {
                override fun onTextAvailable(event: ProcessEvent, outputType: Key<*>) {
                    printed.append(event.text)
                }
            })
            val summary = "EnvBridge: 3 variables from secrets: [prod:/db] DB_HOST, APP_MODE; [prod:/] API_KEY"
            val masking = SecretMaskingService.getInstance(project)
            masking.started(handler, setOf("prod", "localhost", "s3cr3t-api-key"), summary)
            assertThat(printed.toString()).isEqualTo("$summary\n")

            val filter = SecretMaskingFilterProvider().getDefaultFilters(project).single()
            fun console(text: String, type: ConsoleViewContentType = ConsoleViewContentType.NORMAL_OUTPUT) =
                filter.applyFilter(text, type)?.joinToString("") { it.first } ?: text

            // the summary as the console gets it, whole or line by line
            assertThat(console("$summary\n", ConsoleViewContentType.SYSTEM_OUTPUT)).isEqualTo("$summary\n")
            assertThat(console(summary, ConsoleViewContentType.SYSTEM_OUTPUT)).isEqualTo(summary)
            // program output: exactly as before, also when it arrives together with the summary
            assertThat(console("mode prod on localhost with s3cr3t-api-key\n"))
                .isEqualTo("mode ${SecretValue.MASK} on ${SecretValue.MASK} with ${SecretValue.MASK}\n")
            assertThat(console("$summary\nmode prod\n", ConsoleViewContentType.SYSTEM_OUTPUT)).isEqualTo("$summary\nmode ${SecretValue.MASK}\n")
            assertThat(masking.mask("[prod:/db]")).isEqualTo("[${SecretValue.MASK}:/db]")
        } finally {
            SecretsAppSettings.getInstance().state.maskConsoleOutput = saved
        }
    }

    private fun <T> withMasking(block: (console: (String) -> String) -> T): T {
        val saved = SecretsAppSettings.getInstance().state.maskConsoleOutput
        SecretsAppSettings.getInstance().state.maskConsoleOutput = true
        try {
            val filter = SecretMaskingFilterProvider().getDefaultFilters(project).single()
            return block { text -> filter.applyFilter(text, ConsoleViewContentType.NORMAL_OUTPUT)?.joinToString("") { it.first } ?: text }
        } finally {
            SecretsAppSettings.getInstance().state.maskConsoleOutput = saved
        }
    }

    // ENV-09: a console gets output line by line, so a whole multi-line value never arrives in one chunk
    fun `test each line of a multi-line value is masked when printed line by line`(): Unit = withMasking { console ->
        val pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKB\nab\n-----END PRIVATE KEY-----\n"
        SecretMaskingService.getInstance(project).register(handler, setOf(pem))
        for (line in pem.lines().filter { it.length >= SecretMaskingService.MIN_LENGTH }) {
            assertThat(console("$line\n")).isEqualTo("${SecretValue.MASK}\n")
        }
        // a line shorter than the minimum is not masked on its own (it would hide ordinary output)
        assertThat(console("ab\n")).isEqualTo("ab\n")
        // the whole value in one chunk is still masked as a whole
        assertThat(console(pem)).isEqualTo(SecretValue.MASK)
    }

    fun `test JSON-escaped and URL-encoded forms of a value are masked`(): Unit = withMasking { console ->
        val value = "p@ss \"word\"\nline-two"
        SecretMaskingService.getInstance(project).register(handler, setOf(value))
        assertThat(console("""{"password":"p@ss \"word\"\nline-two"}""")).isEqualTo("""{"password":"${SecretValue.MASK}"}""")
        assertThat(console("GET /?p=p%40ss+%22word%22%0Aline-two")).isEqualTo("GET /?p=${SecretValue.MASK}")
        assertThat(console("GET /?p=p%40ss%20%22word%22%0Aline-two")).isEqualTo("GET /?p=${SecretValue.MASK}")
    }

    // ENV-19: the values are registered before startNotify(), so the process's first output is masked too
    fun `test values are masked from processStarting on, before the process is started`(): Unit = withMasking { console ->
        val env = ExecutionEnvironment().apply { putUserData(SecretsProgramRunner.SECRET_VALUES, setOf("early-s3cr3t")) }
        SecretMaskingExecutionListener(project).processStarting(DefaultRunExecutor.EXECUTOR_ID, env, handler)
        assertThat(handler.isStartNotified).isFalse()
        assertThat(console("boot: early-s3cr3t\n")).isEqualTo("boot: ${SecretValue.MASK}\n")
    }
}
