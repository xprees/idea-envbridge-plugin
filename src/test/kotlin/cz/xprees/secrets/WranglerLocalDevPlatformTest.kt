package cz.xprees.secrets

import com.intellij.codeInsight.daemon.impl.HighlightInfo
import com.intellij.execution.RunManager
import com.intellij.execution.configurations.ConfigurationTypeUtil
import com.intellij.execution.executors.DefaultRunExecutor
import com.intellij.execution.runners.ProgramRunner
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.lang.javascript.buildTools.npm.rc.NpmCommand
import com.intellij.lang.javascript.buildTools.npm.rc.NpmRunConfiguration
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.cloudflare.wrangler.DevVarsFill
import cz.xprees.secrets.cloudflare.wrangler.LocalDevSource
import cz.xprees.secrets.cloudflare.wrangler.LocalSecretsStoreSeed
import cz.xprees.secrets.cloudflare.wrangler.WranglerDevVarsInspection
import cz.xprees.secrets.cloudflare.wrangler.WranglerLaunch
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import cz.xprees.secrets.run.DotenvTools
import cz.xprees.secrets.run.EnvFileReferences
import cz.xprees.secrets.run.SecretsProgramRunner
import org.assertj.core.api.Assertions.assertThat
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/**
 * The Wrangler local dev bridge against [MockInfisical] (bound environment `dev`: DB_PASSWORD=dev-pass, API_KEY=dev-key): a
 * `wrangler dev` npm configuration gets values through its environment without a file, *Fill .dev.vars*, the missing-names
 * inspection and seeding the local Secrets Store with a fake Wrangler.
 */
class WranglerLocalDevPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "wrangler-dev-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
            mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to mock.clientId),
        )
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), mock.clientSecret)
        SecretsAppSettings.getInstance().setConnections(listOf(connection))
        bind("dev")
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

    private fun bind(environment: String) = ProjectSecretsSettings.getInstance(project).update {
        connectionId = connection.id
        projectId = "p1"
        this.environment = environment
        path = null
        useProjectFile = false
    }

    private fun worker(toml: String): Path {
        val dir = Files.createTempDirectory("worker")
        // Its own repository, so .gitignore lookups never climb into another one
        Files.createDirectory(dir.resolve(".git"))
        Files.writeString(dir.resolve("package.json"), """{"scripts":{"dev":"wrangler dev","start":"vite"},"devDependencies":{"wrangler":"4.171.0"}}""")
        Files.writeString(dir.resolve("wrangler.toml"), toml)
        LocalFileSystem.getInstance().refreshAndFindFileByNioFile(dir)
        return dir
    }

    private fun files(dir: Path): List<String> = Files.list(dir).use { s -> s.map { it.fileName.toString() }.sorted().toList() }

    private fun npm(dir: Path, script: String = "dev"): NpmRunConfiguration {
        val type = ConfigurationTypeUtil.findConfigurationType("js.build_tools.npm")!!
        val template = type.configurationFactories.first().createTemplateConfiguration(project)
        val configuration = RunManager.getInstance(project).createConfiguration(template, template.factory!!).configuration as NpmRunConfiguration
        configuration.runSettings = configuration.runSettings.toBuilder()
            .setPackageJsonPath(dir.resolve("package.json").toString()).setCommand(NpmCommand.RUN_SCRIPT).setScriptNames(listOf(script)).build()
        return configuration
    }

    /** What the runner would hand the process: references resolved, then the Wrangler adjustment. */
    private fun launchEnvironment(configuration: NpmRunConfiguration): WranglerLaunch.Adjusted {
        val resolver = LaunchSecretResolver.getInstance(project)
        val (envs, _) = EnvFileReferences.effective(configuration, emptyMap(), resolver)
        val resolved = resolver.resolve(resolver.plan(envs))
        val injected = resolved.sources.filterValues { it !is EnvResolution.Source.Explicit }.keys
        return WranglerLaunch.adjust(WranglerLaunch.target(configuration, emptyMap()), resolved.environment, injected, parent = emptyMap())
    }

    fun `test wrangler dev gets values through its environment and no file is written`() {
        val dir = worker("name = \"api\"\n")
        Files.writeString(dir.resolve(".env"), "API_KEY=infisical://API_KEY\nPLAIN=1\n")
        val configuration = npm(dir)

        assertThat(EnvFileReferences.dotenvTool(configuration)?.tool).isEqualTo(DotenvTools.Tool.WRANGLER)
        assertThat(ProgramRunner.getRunner(DefaultRunExecutor.EXECUTOR_ID, configuration)).isInstanceOf(SecretsProgramRunner::class.java)
        val before = files(dir)
        val target = WranglerLaunch.target(configuration, emptyMap())!!
        assertThat(target.config).isEqualTo(dir.resolve("wrangler.toml"))
        assertThat(WranglerLaunch.modelOf(project, target.config)?.workers?.map { it.script }).containsExactly("api")
        assertThat(target.declaresSecrets).isFalse()
        assertThat(target.devVars).isNull()

        val launched = launchEnvironment(configuration)
        assertThat(launched.environment).containsEntry("API_KEY", "dev-key").containsEntry("CLOUDFLARE_INCLUDE_PROCESS_ENV", "true")
        assertThat(launched.warnings).isEmpty()
        // Nothing on disk: the values only went into the process environment of the copy
        assertThat(files(dir)).isEqualTo(before)
        assertThat(Files.readString(dir.resolve(".env"))).doesNotContain("dev-key")

        // A Worker that declares secrets.required takes them from the process by itself
        val toml = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(dir.resolve("wrangler.toml"))!!
        com.intellij.openapi.application.WriteAction.run<RuntimeException> {
            toml.setBinaryContent("name = \"api\"\n[secrets]\nrequired = [\"API_KEY\"]\n".toByteArray())
        }
        com.intellij.psi.PsiDocumentManager.getInstance(project).commitAllDocuments()
        assertThat(WranglerLaunch.modelOf(project, target.config)?.workers?.single()?.required?.map { it.value }).containsExactly("API_KEY")
        assertThat(WranglerLaunch.target(configuration, emptyMap())!!.declaresSecrets).isTrue()
        assertThat(launchEnvironment(configuration).environment).containsEntry("API_KEY", "dev-key").doesNotContainKey("CLOUDFLARE_INCLUDE_PROCESS_ENV")

        // A .dev.vars file shuts the process environment out: a warning naming it, nothing written
        Files.writeString(dir.resolve(".dev.vars"), "OTHER=1\n")
        val blocked = launchEnvironment(configuration)
        assertThat(blocked.warnings.single()).contains(".dev.vars", "API_KEY").doesNotContain("dev-key")
        assertThat(Files.readString(dir.resolve(".dev.vars"))).isEqualTo("OTHER=1\n")
    }

    fun `test vite with the cloudflare plugin is a local worker too`() {
        val dir = worker("name = \"api\"\n")
        Files.writeString(dir.resolve("package.json"), """{"scripts":{"dev":"vite"},"devDependencies":{"@cloudflare/vite-plugin":"1.72.1"}}""")
        val target = WranglerLaunch.target(npm(dir), mapOf("CLOUDFLARE_ENV" to "staging"))!!
        assertThat(target.tool).isEqualTo(DotenvTools.Tool.VITE)
        assertThat(target.env).isEqualTo("staging")
        // Without the plugin, Vite is just Vite
        Files.writeString(dir.resolve("package.json"), """{"scripts":{"dev":"vite"}}""")
        assertThat(WranglerLaunch.target(npm(dir), emptyMap())).isNull()
    }

    private val required = "name = \"api\"\n[secrets]\nrequired = [\"API_KEY\", \"DB_PASSWORD\", \"MISSING\"]\n[env.staging]\nname = \"api-staging\"\n[env.staging.secrets]\nrequired = [\"API_KEY\"]\n"

    fun `test fill dev vars adds by default, overwrites only when ticked, owner-only and offered to gitignore`() {
        val dir = worker(required)
        val devVars = dir.resolve(".dev.vars")
        Files.writeString(devVars, "DB_PASSWORD=old\nOTHER=keep\n")
        val source = LocalDevSource.bound(project)!!
        val rows = DevVarsFill.rows(listOf("API_KEY", "DB_PASSWORD", "MISSING"), source.source.keys(), DevVarsFill.existingNames(devVars))
        assertThat(rows.map { Triple(it.name, it.action, it.selected) }).containsExactly(
            Triple("API_KEY", DevVarsFill.Action.ADD, true),
            Triple("DB_PASSWORD", DevVarsFill.Action.OVERWRITE, false),
            Triple("MISSING", DevVarsFill.Action.ADD, false),
        )
        assertThat(rows.last().problem).isNotNull()
        assertThat(DevVarsFill.needsGitignore(project, devVars)).isTrue()

        var asked = 0
        val report = DevVarsFill.run(project, dir, null, DevVarsFill.Mode.VALUES, rows, source, addToGitignore = true,
            confirmPlaintext = { count, file -> asked++; assertThat(count).isEqualTo(1); assertThat(file).isEqualTo(".dev.vars"); true },
            confirmProduction = { error("not production") })
        assertThat(asked).isEqualTo(1)
        assertThat(report.written).containsExactly("API_KEY")
        assertThat(report.refused).isNull()
        assertThat(Files.readString(devVars)).isEqualTo("DB_PASSWORD=old\nOTHER=keep\nAPI_KEY=dev-key\n")
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(devVars))).isEqualTo("rw-------")
        }
        assertThat(report.toString()).doesNotContain("dev-key")
        val gitignore = report.gitignore!!
        assertThat(Files.readString(gitignore)).contains(".dev.vars*")
        assertThat(DevVarsFill.needsGitignore(project, devVars)).isFalse()

        // Ticking the existing name overwrites it; .gitignore isn't touched again
        val overwrite = rows.map { if (it.name == "DB_PASSWORD") it.copy(selected = true) else it.copy(selected = false) }
        val second = DevVarsFill.run(project, dir, null, DevVarsFill.Mode.VALUES, overwrite, source, addToGitignore = true, { _, _ -> true }, { true })
        assertThat(second.gitignore).isNull()
        assertThat(Files.readString(devVars)).isEqualTo("DB_PASSWORD=dev-pass\nOTHER=keep\nAPI_KEY=dev-key\n")

        // Declining the plaintext confirmation writes nothing and reads nothing
        val declined = DevVarsFill.run(project, dir, "staging", DevVarsFill.Mode.VALUES, rows, source, addToGitignore = false, { _, _ -> false }, { true },
            readValues = { error("values must not be read") })
        assertThat(declined.cancelled).isTrue()
        assertThat(Files.exists(dir.resolve(".dev.vars.staging"))).isFalse()
    }

    fun `test fill writes references into env files without reading values`() {
        val dir = worker(required)
        val source = LocalDevSource.bound(project)!!
        val rows = DevVarsFill.rows(listOf("API_KEY"), source.source.keys(), emptySet())
        val report = DevVarsFill.run(project, dir, "staging", DevVarsFill.Mode.REFERENCES, rows, source, addToGitignore = true,
            { _, _ -> error("no plaintext") }, { error("no values") }, readValues = { error("values must not be read") })
        assertThat(report.file).isEqualTo(".env.staging")
        val text = Files.readString(dir.resolve(".env.staging"))
        // Explicit about the environment: a bare reference in .env.staging would read the environment the name stands for
        assertThat(text).contains("API_KEY=").contains("infisical://").contains("dev").doesNotContain("dev-key")
        assertThat(report.gitignore).isNull()
        assertThat(Files.exists(dir.resolve(".gitignore"))).isFalse()
        // Top level: .env, the bound environment's short form
        DevVarsFill.run(project, dir, null, DevVarsFill.Mode.REFERENCES, rows, source, false, { _, _ -> false }, { false })
        assertThat(Files.readString(dir.resolve(".env"))).isEqualTo("API_KEY=infisical://API_KEY\n")
    }

    fun `test production source asks first`() {
        bind("prod")
        val dir = worker(required)
        val source = LocalDevSource.bound(project)!!
        assertThat(source.scope.environment).isEqualTo("prod")
        val rows = listOf(DevVarsFill.Row("DB_PASSWORD", DevVarsFill.Action.ADD, true))
        var askedProduction = false
        val report = DevVarsFill.run(project, dir, null, DevVarsFill.Mode.VALUES, rows, source, false, { _, _ -> true }, { askedProduction = true; false })
        assertThat(askedProduction).isTrue()
        assertThat(report.cancelled).isTrue()
        assertThat(Files.exists(dir.resolve(".dev.vars"))).isFalse()
    }

    private fun warnings() = myFixture.doHighlighting(HighlightSeverity.WARNING).mapNotNull(HighlightInfo::getDescription)

    fun `test required names missing from dev vars are reported with a fix`() {
        myFixture.enableInspections(WranglerDevVarsInspection::class.java)
        myFixture.addFileToProject(".dev.vars", "API_KEY=x\n")
        myFixture.addFileToProject(".dev.vars.staging", "OTHER=x\n")
        myFixture.configureByText("wrangler.toml", required.replace("\"DB_PASSWORD\"", "\"DB_PASS<caret>WORD\""))
        val found = warnings()
        assertThat(found).contains(
            "Secret DB_PASSWORD isn't in .dev.vars, so wrangler dev won't have it",
            "Secret MISSING isn't in .dev.vars, so wrangler dev won't have it",
            "Secret API_KEY isn't in .dev.vars.staging, so wrangler dev won't have it",
        )
        assertThat(found).doesNotContain("Secret API_KEY isn't in .dev.vars, so wrangler dev won't have it")
        assertThat(myFixture.getAllQuickFixes().map { it.text }).contains("Fill .dev.vars from secret manager")
    }

    fun `test no dev vars file, no warning`() {
        myFixture.enableInspections(WranglerDevVarsInspection::class.java)
        myFixture.configureByText("wrangler.toml", required)
        assertThat(warnings().filter { it.contains(".dev.vars") }).isEmpty()
    }

    private fun bindings(dir: Path) = WranglerLaunch.modelOf(project, dir.resolve("wrangler.toml"))!!.bindings

    fun `test seeding runs the project's wrangler with the value on stdin only`() {
        val dir = worker(
            """
            name = "api"
            secrets_store_secrets = [
              { binding = "DB", store_id = "8f7a1cdced6342c18d223ece462fd88d", secret_name = "DB_PASSWORD" },
              { binding = "BAD", store_id = "../etc", secret_name = "API_KEY" },
              { binding = "FLAG", store_id = "8f7a1cdced6342c18d223ece462fd88d", secret_name = "-rf" },
              { binding = "NONE", store_id = "8f7a1cdced6342c18d223ece462fd88d", secret_name = "NOT_IN_SOURCE" },
            ]
            """.trimIndent(),
        )
        val source = LocalDevSource.bound(project)!!
        val rows = LocalSecretsStoreSeed.rows(bindings(dir), source.source.keys())
        assertThat(rows.map { it.binding to it.enabled }).containsExactly("DB" to true, "BAD" to false, "FLAG" to false, "NONE" to false)

        // Without the project's Wrangler nothing runs
        assertThat(LocalSecretsStoreSeed.run(project, dir.resolve("wrangler.toml"), rows, source, { true }).refused).contains("node_modules/.bin/wrangler")

        val calls = mutableListOf<Triple<List<String>, Path, String>>()
        Files.createDirectories(dir.resolve("node_modules/.bin"))
        Files.writeString(dir.resolve("node_modules/.bin/wrangler"), "#!/bin/sh\n")
        val report = LocalSecretsStoreSeed.run(project, dir.resolve("wrangler.toml"), rows, source, { true },
            runner = { command, directory, input -> calls += Triple(command, directory, input); 0 to "Created secret! (Value: REDACTED)" })
        assertThat(report.written).containsExactly("DB_PASSWORD")
        val (command, directory, input) = calls.single()
        assertThat(directory).isEqualTo(dir)
        assertThat(input).isEqualTo("dev-pass")
        assertThat(command).contains("create", "8f7a1cdced6342c18d223ece462fd88d", "--name=DB_PASSWORD", "--config=wrangler.toml").doesNotContain("--remote", "dev-pass")

        // A failure is reported with the value masked out of Wrangler's output
        val failed = LocalSecretsStoreSeed.run(project, dir.resolve("wrangler.toml"), rows, source, { true }, runner = { _, _, _ -> 1 to "boom dev-pass" })
        assertThat(failed.failed.getValue("DB_PASSWORD")).contains("boom").doesNotContain("dev-pass")
    }

    fun `test seeding with a real process`() {
        if (!Files.getFileStore(Files.createTempDirectory("posix")).supportsFileAttributeView("posix")) return
        val dir = worker("name = \"api\"\n[[secrets_store_secrets]]\nbinding = \"DB\"\nstore_id = \"abc123\"\nsecret_name = \"DB_PASSWORD\"\n")
        val bin = Files.createDirectories(dir.resolve("node_modules/.bin")).resolve("wrangler")
        Files.writeString(bin, "#!/bin/sh\nprintf '%s\\n' \"\$@\" > args.txt\ncat > stdin.txt\n")
        Files.setPosixFilePermissions(bin, PosixFilePermissions.fromString("rwx------"))
        val source = LocalDevSource.bound(project)!!
        val report = LocalSecretsStoreSeed.run(project, dir.resolve("wrangler.toml"), LocalSecretsStoreSeed.rows(bindings(dir), source.source.keys()), source, { true })
        assertThat(report.failed).isEmpty()
        assertThat(report.written).containsExactly("DB_PASSWORD")
        assertThat(Files.readString(dir.resolve("stdin.txt"))).isEqualTo("dev-pass")
        assertThat(Files.readAllLines(dir.resolve("args.txt"))).containsExactly("secrets-store", "secret", "create", "abc123", "--name=DB_PASSWORD", "--scopes=workers", "--config=wrangler.toml")
    }
}
