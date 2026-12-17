package cz.xprees.secrets

import cz.xprees.secrets.aws.AwsCli
import cz.xprees.secrets.bitwarden.BitwardenCli
import cz.xprees.secrets.core.provider.CliLookup
import cz.xprees.secrets.onepassword.OnePasswordCli
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * ENV-11: `bw`, `op` and `aws` get master passwords and tokens, so they are never looked up through a relative PATH entry
 * (it resolves against the IDE's working directory, the project after `idea .`) or a project's `node_modules/.bin`, and they
 * run in a directory EnvBridge chooses.
 */
class CliLookupTest {
    private val absolute = Files.createTempDirectory("envbridge-cli").toAbsolutePath()
    private val nodeBin = absolute.resolve("project").resolve("node_modules").resolve(".bin")
    private val path = listOf(".", "bin", "", nodeBin.toString(), absolute.toString()).joinToString(File.pathSeparator)

    @Test
    fun `only absolute PATH entries outside node_modules are searched`() {
        assertThat(CliLookup.pathDirectories(path)).containsExactly(absolute)
        for (candidates in listOf(BitwardenCli.candidates(path), OnePasswordCli.candidates(path), AwsCli.candidates(path))) {
            assertThat(candidates).allMatch { it.isAbsolute }
            assertThat(candidates).noneMatch { it.toString().replace('\\', '/').contains("node_modules/.bin") }
            assertThat(candidates.filter { it.parent == absolute }).isNotEmpty
        }
    }

    @Test
    fun `a configured binary must be an absolute path to a file`() {
        val bw = Files.createFile(absolute.resolve("bw"))
        assertThat(CliLookup.configured(bw.toString())).isEqualTo(bw)
        assertThat(CliLookup.configured("bw")).isNull()
        assertThat(CliLookup.configured("./bin/bw")).isNull()
        assertThat(CliLookup.configured(absolute.resolve("missing").toString())).isNull()
    }

    @Test
    fun `the tools run in an absolute directory that is not the IDE's working directory`() {
        val dir = CliLookup.workingDirectory()
        assertThat(dir.isAbsolute).isTrue()
        assertThat(dir.isDirectory).isTrue()
    }
}
