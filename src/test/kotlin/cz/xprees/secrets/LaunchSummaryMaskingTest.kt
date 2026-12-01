package cz.xprees.secrets

import com.intellij.execution.process.NopProcessHandler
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
}
