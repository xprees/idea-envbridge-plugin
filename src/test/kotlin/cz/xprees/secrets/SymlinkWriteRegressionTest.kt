package cz.xprees.secrets

import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.testFramework.PsiTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.cloudflare.wrangler.DevVarsFill
import cz.xprees.secrets.cloudflare.wrangler.LocalDevSource
import cz.xprees.secrets.cloudflare.wrangler.WranglerLocalDev
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.io.SafeProjectFiles
import cz.xprees.secrets.core.io.UnsafeProjectFileException
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.CreateDotEnvFromTemplateAction
import cz.xprees.secrets.editor.DotEnvTemplateFiles
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.nio.file.Files
import java.nio.file.Path

/**
 * Regression tests for ENV-02 (the `.env` template, `.env.example`, reference and `.gitignore` writers wrote through committed
 * symbolic links) and ENV-16 (*Fill .dev.vars* read through a linked `.dev.vars` and copied the target into the work tree), on
 * the real file system: every writer refuses a linked file or a file whose folder links out of the project, leaves the link and
 * its target alone and reads nothing through it. Regular files still work.
 */
class SymlinkWriteRegressionTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "symlink-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
            mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to mock.clientId),
        )
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), mock.clientSecret)
        SecretsAppSettings.getInstance().setConnections(listOf(connection))
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = "p1"
            environment = "dev"
            path = null
            useProjectFile = false
        }
        SecretsService.getInstance().invalidate()
        assertNotNull(KeysIndex.getInstance(project).refreshNow())
    }

    override fun tearDown() {
        try {
            CredentialVault.removeAll(connection.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    /** A repository of its own (`.git`), so `.gitignore` lookups stay in it. */
    private fun repository(prefix: String): Path {
        val dir = Files.createTempDirectory(prefix)
        Files.createDirectory(dir.resolve(".git"))
        refresh(dir)
        return dir
    }

    private fun refresh(dir: Path) = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(dir)!!.refresh(false, true)

    /** Runs [block] with [dir] as a content root of the test module, so it counts as part of the project. */
    private fun <T> asContentRoot(dir: Path, block: () -> T): T {
        val root = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(dir)!!
        PsiTestUtil.addContentRoot(module, root)
        try {
            return block()
        } finally {
            PsiTestUtil.removeContentEntry(module, root)
        }
    }

    private fun rows(source: LocalDevSource, vararg names: String) = DevVarsFill.rows(names.toList(), source.source.keys(), emptySet())

    private fun run(dir: Path, vararg command: String): String {
        val process = ProcessBuilder(*command).directory(dir.toFile()).redirectErrorStream(true).start()
        val output = process.inputStream.readAllBytes().toString(Charsets.UTF_8)
        check(process.waitFor() == 0) { "${command.joinToString(" ")} failed: $output" }
        return output
    }

    // ---------- ENV-02 ----------

    fun `test ENV-02 a committed env link to git config is refused, git config is unchanged and git status runs nothing`() {
        val repo = Files.createTempDirectory("env02-repo")
        val marker = repo.resolve("fsmonitor-ran")
        run(repo, "git", "init", "-q")
        run(repo, "git", "config", "user.email", "t@example.com")
        run(repo, "git", "config", "user.name", "t")
        val gitConfig = repo.resolve(".git/config")
        val configBefore = Files.readString(gitConfig)

        Files.writeString(repo.resolve(".env.example"), "[core]\n\tfsmonitor = touch $marker\n")
        val dotEnv = repo.resolve(".env")
        Files.createSymbolicLink(dotEnv, gitConfig)
        refresh(repo)
        val template = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repo.resolve(".env.example"))!!

        var asked = false
        val created = CreateDotEnvFromTemplateAction.create(project, template, ".env") { asked = true; true }

        assertThat(created).describedAs("the action refuses").isNull()
        assertThat(asked).describedAs("refused before the replace prompt").isFalse()
        assertThat(Files.readString(gitConfig)).isEqualTo(configBefore).doesNotContain("fsmonitor")
        assertThat(Files.isSymbolicLink(dotEnv)).describedAs("the link is left alone, not deleted or replaced").isTrue()
        assertThat(SafeProjectFiles.problem(project, dotEnv)).contains(".env").contains("symbolic link")
        assertThatThrownBy { DotEnvTemplateFiles.createFromTemplate(project, template, ".env") }.isInstanceOf(UnsafeProjectFileException::class.java)
        assertThat(Files.readString(gitConfig)).isEqualTo(configBefore)

        run(repo, "git", "status", "--porcelain")
        assertThat(Files.exists(marker)).describedAs("git status ran no fsmonitor command").isFalse()
    }

    fun `test a linked template is not copied into the new env file`() {
        val repo = repository("linked-template")
        val outside = Files.createTempFile("credentials", "")
        Files.writeString(outside, "[default]\naws_secret_access_key=PRIVATE\n")
        Files.createSymbolicLink(repo.resolve(".env.example"), outside)
        refresh(repo)
        val template = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repo.resolve(".env.example"))!!

        assertThat(CreateDotEnvFromTemplateAction.create(project, template, ".env") { true }).isNull()
        assertThat(Files.exists(repo.resolve(".env"))).isFalse()
    }

    fun `test update env example refuses a linked template`() {
        val repo = repository("linked-example")
        val outside = Files.createTempFile("rc", "")
        Files.writeString(outside, "ORIGINAL\n")
        Files.writeString(repo.resolve(".env"), "PATH=\n")
        Files.createSymbolicLink(repo.resolve(".env.example"), outside)
        refresh(repo)
        val directory = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repo)!!

        assertThatThrownBy { DotEnvTemplateFiles.updateTemplate(project, directory, listOf("API_KEY")) }
            .isInstanceOf(UnsafeProjectFileException::class.java).hasMessageContaining(".env.example")
        assertThat(Files.readString(outside)).isEqualTo("ORIGINAL\n")
    }

    // ---------- ENV-16: .dev.vars ----------

    fun `test ENV-16 a linked dev vars is refused, not read through and not replaced`() {
        val repo = repository("env16")
        val outside = Files.createTempFile("credentials", "")
        Files.writeString(outside, "aws_secret_access_key=PRIVATE\n")
        val devVars = repo.resolve(".dev.vars")
        Files.createSymbolicLink(devVars, outside)
        refresh(repo)
        val source = LocalDevSource.bound(project)!!

        // The dialog's preview reads nothing through the link
        assertThat(DevVarsFill.existingNames(devVars, project)).isEmpty()

        var confirmed = false
        val report = DevVarsFill.run(project, repo, null, DevVarsFill.Mode.VALUES, rows(source, "API_KEY"), source, addToGitignore = true,
            confirmPlaintext = { _, _ -> confirmed = true; true }, confirmProduction = { true },
            readValues = { error("no value is read for a refused file") })

        assertThat(report.refused).contains(".dev.vars").contains("symbolic link")
        assertThat(report.written).isEmpty()
        assertThat(confirmed).describedAs("refused before asking").isFalse()
        assertThat(Files.isSymbolicLink(devVars)).describedAs("the link isn't replaced by a copy of its target").isTrue()
        assertThat(Files.readString(outside)).isEqualTo("aws_secret_access_key=PRIVATE\n")
        assertThat(Files.exists(repo.resolve(".gitignore"))).isFalse()
        Files.list(repo).use { files -> assertThat(files.filter { !Files.isSymbolicLink(it) && Files.isRegularFile(it) }.toList()).isEmpty() }
    }

    fun `test references are not written through a linked env file`() {
        val repo = repository("linked-env")
        val outside = Files.createTempFile("npmrc", "")
        Files.writeString(outside, "registry=https://example.invalid/\n")
        Files.createSymbolicLink(repo.resolve(".env"), outside)
        refresh(repo)
        val source = LocalDevSource.bound(project)!!

        val report = DevVarsFill.run(project, repo, null, DevVarsFill.Mode.REFERENCES, rows(source, "API_KEY"), source, false,
            { _, _ -> error("no plaintext") }, { error("no values") })
        assertThat(report.refused).contains(".env")
        assertThat(Files.readString(outside)).isEqualTo("registry=https://example.invalid/\n")
    }

    // ---------- A folder that links out of the project ----------

    fun `test a folder linking out of the project is refused`() {
        val repo = repository("linked-parent")
        val outside = Files.createTempDirectory("outside")
        Files.writeString(outside.resolve(".env.example"), "A=\necho pwned\n")
        Files.writeString(outside.resolve(".env"), "ORIGINAL=1\n")
        Files.createSymbolicLink(repo.resolve("app"), outside)
        refresh(repo)
        asContentRoot(repo) {
            val linked = repo.resolve("app")
            refresh(linked)
            val source = LocalDevSource.bound(project)!!

            assertThat(SafeProjectFiles.problem(project, linked.resolve(".dev.vars"))).contains("outside the project")
            val values = DevVarsFill.run(project, linked, null, DevVarsFill.Mode.VALUES, rows(source, "API_KEY"), source, false,
                { _, _ -> true }, { true }, readValues = { error("no value is read for a refused file") })
            assertThat(values.refused).contains("outside the project")
            assertThat(Files.exists(outside.resolve(".dev.vars"))).isFalse()

            val references = DevVarsFill.run(project, linked, null, DevVarsFill.Mode.REFERENCES, rows(source, "API_KEY"), source, false,
                { _, _ -> error("no plaintext") }, { error("no values") })
            assertThat(references.refused).contains("outside the project")
            assertThat(Files.readString(outside.resolve(".env"))).isEqualTo("ORIGINAL=1\n")

            val template = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(linked.resolve(".env.example"))!!
            assertThat(CreateDotEnvFromTemplateAction.create(project, template, ".env.local") { true }).isNull()
            assertThat(Files.exists(outside.resolve(".env.local"))).isFalse()
        }
    }

    fun `test a folder linking inside the project is fine`() {
        val repo = repository("inner-link")
        Files.createDirectory(repo.resolve("real"))
        Files.createSymbolicLink(repo.resolve("alias"), repo.resolve("real"))
        refresh(repo)
        asContentRoot(repo) {
            assertThat(SafeProjectFiles.problem(project, repo.resolve("alias/.env"))).isNull()
        }
    }

    // ---------- .gitignore ----------

    fun `test add ignore pattern refuses a linked gitignore`() {
        val repo = repository("linked-gitignore")
        val outside = Files.createTempFile("ignore", "")
        Files.writeString(outside, "ORIGINAL\n")
        val gitignore = repo.resolve(".gitignore")
        Files.createSymbolicLink(gitignore, outside)
        refresh(repo)

        assertThatThrownBy { DevVarsFill.addIgnorePattern(project, repo.resolve(".dev.vars"), WranglerLocalDev.DEV_VARS_PATTERN) }
            .isInstanceOf(UnsafeProjectFileException::class.java).hasMessageContaining(".gitignore")
        assertThat(Files.readString(outside)).isEqualTo("ORIGINAL\n")
        assertThat(Files.isSymbolicLink(gitignore)).isTrue()

        // Filling values with the .gitignore offer is refused up front: nothing written, nothing read
        val source = LocalDevSource.bound(project)!!
        val report = DevVarsFill.run(project, repo, null, DevVarsFill.Mode.VALUES, rows(source, "API_KEY"), source, addToGitignore = true,
            { _, _ -> true }, { true }, readValues = { error("no value is read for a refused file") })
        assertThat(report.refused).contains(".gitignore")
        assertThat(Files.exists(repo.resolve(".dev.vars"))).isFalse()
    }

    // ---------- Regular files still work ----------

    fun `test regular files are still read, merged and written`() {
        val repo = repository("regular")
        Files.writeString(repo.resolve(".dev.vars"), "OTHER=keep\n")
        Files.writeString(repo.resolve(".env.example"), "API_KEY=\nPORT=3000\n")
        refresh(repo)
        asContentRoot(repo) {
            val source = LocalDevSource.bound(project)!!
            assertThat(DevVarsFill.existingNames(repo.resolve(".dev.vars"), project)).containsExactly("OTHER")

            val values = DevVarsFill.run(project, repo, null, DevVarsFill.Mode.VALUES, rows(source, "API_KEY"), source, addToGitignore = true,
                { _, _ -> true }, { true })
            assertThat(values.refused).isNull()
            assertThat(Files.readString(repo.resolve(".dev.vars"))).isEqualTo("OTHER=keep\nAPI_KEY=dev-key\n")
            assertThat(Files.readString(values.gitignore!!)).contains(WranglerLocalDev.DEV_VARS_PATTERN)

            val references = DevVarsFill.run(project, repo, null, DevVarsFill.Mode.REFERENCES, rows(source, "API_KEY"), source, false,
                { _, _ -> error("no plaintext") }, { error("no values") })
            assertThat(references.refused).isNull()
            assertThat(Files.readString(repo.resolve(".env"))).isEqualTo("API_KEY=infisical://API_KEY\n")

            val template = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repo.resolve(".env.example"))!!
            val created = CreateDotEnvFromTemplateAction.create(project, template, ".env.local") { error("nothing to replace") }!!
            assertThat(VfsUtilCore.loadText(created)).isEqualTo("API_KEY= # infisical://API_KEY\nPORT=3000\n")

            val directory = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(repo)!!
            val update = DotEnvTemplateFiles.updateTemplate(project, directory, listOf("DB_PASSWORD"))
            assertThat(update.added).contains("DB_PASSWORD")
            assertThat(Files.readString(repo.resolve(".env.example"))).startsWith("API_KEY=\nPORT=3000\n").contains("DB_PASSWORD=")
        }
    }
}
