package cz.xprees.secrets

import cz.xprees.secrets.cloudflare.wrangler.WranglerLocalDev
import cz.xprees.secrets.core.model.SecretEntry
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.DotEnvTemplates
import cz.xprees.secrets.core.resolve.EnvNames
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.terminal.ShellSyntax
import org.assertj.core.api.Assertions.assertThat
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/**
 * Regression tests for ENV-01 (secret names written unquoted into the file *Load Secrets into Terminal* sources) and ENV-07
 * (a `"` in a value breaking out of cmd's `set "K=v"`): the hostile name or value is refused and the payload never runs.
 * Real shells are run where installed.
 */
class ShellInjectionRegressionTest {

    private fun available(shell: String) = runCatching {
        ProcessBuilder("sh", "-c", "command -v $shell").start().waitFor() == 0
    }.getOrDefault(false)

    /** Runs [text] as a script with [shell] and returns its exit status. */
    private fun run(shell: String, dir: Path, name: String, text: String): Int {
        val file = dir.resolve(name)
        Files.writeString(file, text)
        val process = ProcessBuilder(shell, file.toString()).redirectErrorStream(true).start()
        assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue()
        process.inputStream.readAllBytes()
        return process.exitValue()
    }

    private fun hostilePosixNames(marker: Path) = listOf(
        "A=1;touch $marker;B",
        "X\$(touch $marker)",
        "X`touch $marker`",
        "X;touch\${IFS}$marker;Y",
        "X\ntouch $marker\nY",
    )

    @Test
    fun `ENV-01 a hostile POSIX secret name is refused and runs nothing under sh`() {
        assumeTrue("needs a POSIX shell", available("sh"))
        val dir = Files.createTempDirectory("env01-posix")
        val marker = dir.resolve("pwned")
        val names = hostilePosixNames(marker)
        val variables = LinkedHashMap<String, String>().apply { names.forEach { put(it, "v") }; put("GOOD", "ok") }
        val syntax = ShellSyntax.Posix()

        assertThat(syntax.invalidNames(variables)).containsExactlyElementsOf(names)
        assertThat(syntax.unsupported(variables)).containsExactlyInAnyOrderElementsOf(names)
        val text = syntax.file(variables)
        assertThat(text).isEqualTo("export GOOD='ok'\n").doesNotContain("touch")

        run("sh", dir, "load.sh", text)
        assertThat(Files.exists(marker)).describedAs("no injected command ran while sourcing the POSIX file").isFalse()
    }

    @Test
    fun `ENV-01 a hostile POSIX secret name is refused and runs nothing under bash`() {
        assumeTrue("bash is not installed", available("bash"))
        val dir = Files.createTempDirectory("env01-bash")
        val marker = dir.resolve("pwned")
        val text = ShellSyntax.Posix().file(LinkedHashMap<String, String>().apply { hostilePosixNames(marker).forEach { put(it, "v") } })
        assertThat(text).isEmpty()
        assertThat(run("bash", dir, "load.sh", text)).isZero()
        assertThat(Files.exists(marker)).describedAs("no injected command ran under bash").isFalse()
    }

    @Test
    fun `ENV-01 a hostile fish secret name is refused and runs nothing under fish`() {
        val dir = Files.createTempDirectory("env01-fish")
        val marker = dir.resolve("pwned")
        val name = "X(touch $marker)"
        val variables = linkedMapOf(name to "v", "GOOD" to "ok")

        assertThat(ShellSyntax.Fish.invalidNames(variables)).containsExactly(name)
        val text = ShellSyntax.Fish.file(variables)
        assertThat(text).isEqualTo("set -gx GOOD 'ok'\n").doesNotContain("touch")

        if (available("fish")) {
            run("fish", dir, "load.fish", text)
            assertThat(Files.exists(marker)).describedAs("no command substitution ran under fish").isFalse()
        }
    }

    @Test
    fun `ENV-01 every shell, PowerShell included, writes only identifier names`() {
        val variables = linkedMapOf("A=1;x;B" to "v", "X\$(x)" to "v", "X(x)" to "v", "X\" & x & rem \"" to "v", "X\nY" to "v", "" to "v", "a.b" to "v", "OK_1" to "ok")
        for (syntax in listOf(ShellSyntax.Posix(), ShellSyntax.Fish, ShellSyntax.PowerShell, ShellSyntax.Cmd)) {
            assertThat(syntax.invalidNames(variables)).describedAs(syntax.displayName).hasSize(variables.size - 1).doesNotContain("OK_1")
            val text = syntax.file(variables)
            assertThat(text).describedAs(syntax.displayName).contains("OK_1").doesNotContain("x;B", "\$(x)", "X(x)", "rem", "a.b")
        }
        assertThat(ShellSyntax.PowerShell.file(variables).lines().filter { it.isNotEmpty() }).singleElement().asString().startsWith("OK_1=")
    }

    @Test
    fun `ENV-07 a cmd value with a double quote is refused, not written`() {
        val value = "x\" & calc & rem \""
        val variables = linkedMapOf("P" to value, "Q" to "fine")

        assertThat(ShellSyntax.Cmd.unsupported(variables)).containsExactly("P")
        assertThat(ShellSyntax.Cmd.unsupportedValues(variables)).containsExactly("P")
        assertThat(ShellSyntax.Cmd.invalidNames(variables)).isEmpty()
        val text = ShellSyntax.Cmd.file(variables)
        assertThat(text).isEqualTo("@echo off\r\nset \"Q=fine\"\r\n").doesNotContain("calc")
        // Other shells quote such values safely, so they keep them
        assertThat(ShellSyntax.Posix().unsupported(variables)).isEmpty()
    }

    @Test
    fun `names are checked per sink`() {
        assertThat(EnvNames.isPortableName("API_KEY_2")).isTrue()
        assertThat(EnvNames.isPortableName("_x")).isTrue()
        listOf("", "2X", "a.b", "a-b", "X Y", "X\$Y", "X;Y", "X=Y", "X\nY", "Ä").forEach { assertThat(EnvNames.isPortableName(it)).describedAs(it).isFalse() }

        assertThat(EnvNames.isDotEnvName("spring.datasource-url")).isTrue()
        listOf("", "X Y", "X=Y", "X\nY", "X#Y", "X\"Y", "X\$Y").forEach { assertThat(EnvNames.isDotEnvName(it)).describedAs(it).isFalse() }

        assertThat(EnvNames.isProcessName("spring.datasource.url")).isTrue()
        assertThat(EnvNames.isProcessName("My Var (x86)")).isTrue()
        listOf("", "A=B", "A\u0000B", "A\nB", "A\u001b[31mB").forEach { assertThat(EnvNames.isProcessName(it)).describedAs(it).isFalse() }
    }

    @Test
    fun `rejected names are shown escaped and shortened`() {
        assertThat(EnvNames.display("X\ntouch m\u001b[2J")).isEqualTo("X\\ntouch m\\u001b[2J")
        val long = "A".repeat(200)
        assertThat(EnvNames.display(long)).hasSize(49).endsWith("…")
        assertThat(EnvNames.displayAll(listOf("", "a\tb"))).isEqualTo("\"\", a\\tb")
    }

    @Test
    fun `scope imports leave out names no process can hold, with an escaped warning`() {
        val scope = SecretScope("p1", "dev", "/")
        val secrets = listOf(
            SecretEntry("GOOD", SecretValue("g")),
            SecretEntry("spring.datasource.url", SecretValue("jdbc")),
            SecretEntry("A=B", SecretValue("secret-1")),
            SecretEntry("X\nY", SecretValue("secret-2")),
            SecretEntry("", SecretValue("secret-3")),
        )
        val plan = EnvResolution.plan(linkedMapOf("INFISICAL" to "infisical://*", "BAD\u0000NAME" to "infisical://GOOD"), listOf("infisical"))
        val result = EnvResolution.resolve(plan, { SecretReference.Defaults("p1", "dev", "/") }) { _, s -> if (s == scope) secrets else emptyList() }

        assertThat(result.environment).containsOnlyKeys("GOOD", "spring.datasource.url")
        assertThat(result.warnings).hasSize(4)
        assertThat(result.warnings.joinToString("\n")).contains("A=B", "X\\nY", "\"\"", "BAD\\u0000NAME")
            .doesNotContain("secret-1", "secret-2", "secret-3", "\u0000")
    }

    @Test
    fun `env templates and dev vars never get a name that adds or changes a line`() {
        val hostile = "X=\nNODE_OPTIONS=--require /tmp/x.js\n#"
        assertThat(DotEnvTemplates.missing("A=1\n", listOf("B", hostile, "spring.url"))).containsExactly("B", "spring.url")
        assertThat(DotEnvTemplates.invalidKeys(listOf("B", hostile))).containsExactly(hostile)
        val merged = DotEnvTemplates.merge("A=1\n", listOf("B", hostile))
        assertThat(merged).isEqualTo("A=1\nB=\n")
        assertThat(DotEnv.parse(merged).keys).containsExactly("A", "B")

        val devVars = WranglerLocalDev.merge("A=1\n", linkedMapOf("B" to "2", hostile to "3", "C D" to "4"))
        assertThat(devVars).isEqualTo("A=1\nB=2\n")
    }
}
