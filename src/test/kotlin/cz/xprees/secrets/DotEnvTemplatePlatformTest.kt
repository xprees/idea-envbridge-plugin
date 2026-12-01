package cz.xprees.secrets

import com.intellij.execution.RunManager
import com.intellij.execution.configuration.EnvironmentVariablesData
import com.intellij.execution.configurations.ConfigurationTypeUtil
import com.intellij.execution.executors.DefaultRunExecutor
import com.intellij.execution.runners.ProgramRunner
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.lang.javascript.buildTools.npm.rc.NpmRunConfiguration
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.CreateDotEnvFromTemplateAction
import cz.xprees.secrets.editor.DotEnvPlaintextSecretInspection
import cz.xprees.secrets.editor.DotEnvTemplateFiles
import cz.xprees.secrets.editor.DotEnvTemplateOutdatedInspection
import cz.xprees.secrets.editor.DotEnvTemplateUnsetKeyInspection
import cz.xprees.secrets.editor.UpdateDotEnvTemplateAction
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import cz.xprees.secrets.run.EnvFileReferences
import cz.xprees.secrets.run.LaunchChecks
import cz.xprees.secrets.run.SecretsProgramRunner
import org.assertj.core.api.Assertions.assertThat
import java.nio.file.Files
import java.nio.file.Path

/**
 * `.env` templates (`.env.example`, …): no plaintext warnings or Bind / Extract there, never read at launch, the missing-keys
 * warning of launches, the template inspections, *Update .env.example* and *Create .env from Template…*. Secret values never end
 * up in a file.
 */
class DotEnvTemplatePlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection
    private val app get() = SecretsAppSettings.getInstance().state

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "template-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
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
            app.layeredEnvFiles = false
            CredentialVault.removeAll(connection.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private val secretValues = listOf("dev-pass", "dev-key", "Server=db;Password=dev")

    private fun assertNoSecretValues(text: String) = secretValues.forEach { assertThat(text).doesNotContain(it) }

    // 1. Quiet templates

    fun `test templates get no plaintext warnings and no bind or extract intentions`() {
        myFixture.enableInspections(DotEnvPlaintextSecretInspection::class.java)
        for (name in listOf(".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", ".env.local.example")) {
            myFixture.configureByText(name, "DB_PASSWORD=dev-pass\nAPI_KEY=<caret>\n")
            assertThat(myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING).filter { it.description?.contains("secret manager") == true })
                .describedAs(name).isEmpty()
            val intentions = myFixture.availableIntentions.map { it.familyName }
            assertThat(intentions).describedAs(name).doesNotContain("Bind to Secret", "Bind to Secret…", "Extract Value to Secret Manager…")
            myFixture.editor.caretModel.moveToOffset(myFixture.editor.document.text.indexOf("dev-pass"))
            assertThat(myFixture.availableIntentions.map { it.familyName }).describedAs(name)
                .doesNotContain("Bind to Secret…", "Extract Value to Secret Manager…")
        }
        // The same lines in a real .env file are reported and can be bound
        myFixture.configureByText(".env", "DB_PASSWORD=dev-pass\nAPI_KEY=<caret>\n")
        assertThat(myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING).filter { it.description?.contains("secret manager") == true }).hasSize(1)
        assertNotNull(myFixture.getAvailableIntention("Bind to Secret"))
    }

    // Launch: templates are never read

    private fun npm(packageDir: Path, envFile: Path? = null): NpmRunConfiguration {
        val type = ConfigurationTypeUtil.findConfigurationType("js.build_tools.npm")!!
        val template = type.configurationFactories.first().createTemplateConfiguration(project)
        val configuration = RunManager.getInstance(project).createConfiguration(template, template.factory!!).configuration as NpmRunConfiguration
        Files.writeString(packageDir.resolve("package.json"), "{}")
        configuration.runSettings = configuration.runSettings.toBuilder()
            .setEnvData(EnvironmentVariablesData.create(emptyMap(), true, envFile?.toString()))
            .setPackageJsonPath(packageDir.resolve("package.json").toString()).build()
        return configuration
    }

    fun `test templates are never read at launch, not even layered with an environment named like one`() {
        val dir = Files.createTempDirectory("template-launch")
        for (name in listOf(".env.example", ".env.sample", ".env.template", ".env.dist", "example.env")) {
            Files.writeString(dir.resolve(name), "FROM_TEMPLATE=infisical://API_KEY\n")
        }
        val configuration = npm(dir)
        val resolver = LaunchSecretResolver.getInstance(project)
        assertThat(EnvFileReferences.dotenvFiles(configuration)).isEmpty()
        assertThat(EnvFileReferences.hasReferences(configuration, resolver)).isFalse()
        assertThat(ProgramRunner.getRunner(DefaultRunExecutor.EXECUTOR_ID, configuration)).isNotInstanceOf(SecretsProgramRunner::class.java)

        app.layeredEnvFiles = true
        for (environment in listOf("example", "sample", "template", "dist")) {
            assertThat(EnvFileReferences.layerNames(environment)).containsExactly(".env.schema", ".env", ".env.local")
            assertThat(EnvFileReferences.dotenvFiles(configuration, environment)).isEmpty()
            val prepared = EnvFileReferences.prepare(configuration, emptyMap(), resolver, environment)
            assertThat(prepared.envs).doesNotContainKey("FROM_TEMPLATE")
            assertThat(prepared.fileValues).doesNotContainKey("FROM_TEMPLATE")
        }
        assertThat(EnvFileReferences.layerNames("staging")).contains(".env.staging", ".env.staging.local")
    }

    // 2. Missing keys: launch warning

    fun `test keys a template requires that the launch doesn't provide are a warning, not a stop`() {
        val dir = Files.createTempDirectory("template-missing")
        Files.writeString(dir.resolve(".env"), "FROM_SECRET=infisical://API_KEY\nFROM_FILE=1\nEMPTY_IN_FILE=\n")
        Files.writeString(
            dir.resolve(".env.example"),
            "# Required\nFROM_SECRET=\nFROM_FILE=\nEMPTY_IN_FILE=\nFROM_CONFIG=\nFROM_PARENT=\nNOWHERE=\n# Optional\nWITH_DEFAULT=3000\n# @optional\nOPTIONAL=\n",
        )
        val configuration = npm(dir)
        val resolver = LaunchSecretResolver.getInstance(project)
        assertThat(ProgramRunner.getRunner(DefaultRunExecutor.EXECUTOR_ID, configuration)).isInstanceOf(SecretsProgramRunner::class.java)
        val configured = mapOf("FROM_CONFIG" to "x")
        val prepared = EnvFileReferences.prepare(configuration, configured, resolver)
        assertThat(prepared.templateRequired.keys).containsExactly("FROM_SECRET", "FROM_FILE", "EMPTY_IN_FILE", "FROM_CONFIG", "FROM_PARENT", "NOWHERE")
        assertThat(prepared.envs).describedAs("the template is not read for values").doesNotContainKeys("NOWHERE", "WITH_DEFAULT")
        val resolved = resolver.resolve(resolver.plan(prepared.envs))
        val outcome = LaunchChecks.apply(prepared, resolved, configured, parent = mapOf("FROM_PARENT" to "/usr", "NOWHERE" to ""))
        assertThat(outcome.missingRequired).isEmpty()
        assertThat(outcome.templateMissing.keys).containsExactly("EMPTY_IN_FILE", "NOWHERE")
        assertThat(outcome.templateWarnings()).containsExactly(".env.example lists variables this launch doesn't set: EMPTY_IN_FILE, NOWHERE")
        assertThat(outcome.environment).containsEntry("FROM_SECRET", "dev-key")

        // An attached file's directory counts too; .env.sample is read when there is no .env.example
        val other = Files.createTempDirectory("template-attached")
        Files.writeString(other.resolve("app.env"), "A=infisical://API_KEY\n")
        Files.writeString(other.resolve(".env.sample"), "A=\nB=\n")
        val attached = npm(Files.createTempDirectory("template-pkg"), other.resolve("app.env"))
        val prepared2 = EnvFileReferences.prepare(attached, emptyMap(), resolver)
        assertThat(prepared2.templateRequired).containsEntry("B", ".env.sample")
        val outcome2 = LaunchChecks.apply(prepared2, resolver.resolve(resolver.plan(prepared2.envs)), emptyMap(), parent = emptyMap())
        assertThat(outcome2.templateMissing.keys).containsExactly("B")
    }

    // 2. Missing keys: editor inspection

    fun `test the template marks required keys neither the secrets nor the env files provide`() {
        myFixture.enableInspections(DotEnvTemplateUnsetKeyInspection::class.java)
        myFixture.addFileToProject(".env", "LOCAL_ONLY=x\nEMPTY_HERE=\nBOUND= # infisical://API_KEY\n")
        myFixture.configureByText(".env.example", "DB_PASSWORD=\nLOCAL_ONLY=\nEMPTY_HERE=\nBOUND=\nMISSING=\nPLACEHOLDER=abc\n")
        val marked = myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING)
            .filter { it.description?.contains("has no value in the .env files") == true }
            .map { myFixture.editor.document.text.substring(it.startOffset, it.endOffset) }
        assertThat(marked).containsExactlyInAnyOrder("EMPTY_HERE", "MISSING")
    }

    // 3. Keys missing from the template: inspection and fix

    fun `test keys of the env files missing from the template are reported and added without values`() {
        myFixture.enableInspections(DotEnvTemplateOutdatedInspection::class.java)
        myFixture.addFileToProject(".env", "PORT=3000\nDB_PASSWORD=dev-pass\nDOCUMENTED=1\n")
        myFixture.addFileToProject(".env.local", "LOCAL_TOKEN=abc\n")
        myFixture.configureByText(".env.example", "# Server\nPORT=8080\n# DOCUMENTED=\n")
        val problems = myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING).mapNotNull { it.description }.filter { it.contains("not listed") }
        assertThat(problems).hasSize(2).anySatisfy { assertThat(it).contains("DB_PASSWORD") }.anySatisfy { assertThat(it).contains("LOCAL_TOKEN") }
        myFixture.launchAction(myFixture.getAllQuickFixes().first { it.text == "Add DB_PASSWORD= to the template" })
        assertThat(myFixture.editor.document.text).isEqualTo("# Server\nPORT=8080\n# DOCUMENTED=\nDB_PASSWORD=\n")
        val left = myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING).mapNotNull { it.description }.filter { it.contains("not listed") }
        assertThat(left).hasSize(1)
        assertThat(left.single()).contains("LOCAL_TOKEN")

        // A second template in the same directory isn't kept up to date
        myFixture.configureByText(".env.sample", "PORT=\n")
        assertThat(myFixture.doHighlighting(HighlightSeverity.WEAK_WARNING).mapNotNull { it.description }.filter { it.contains("not listed") }).isEmpty()
    }

    // 3. Update .env.example

    fun `test update creates the template from the env files and the bound secrets, without values`() {
        val env = myFixture.addFileToProject(".env", "LOCAL=1\nDB_PASSWORD=dev-pass\n").virtualFile
        val directory = env.parent
        val keys = KeysIndex.getInstance(project).current()!!.boundKeys.keys
        val update = DotEnvTemplateFiles.updateTemplate(project, directory, keys)
        assertThat(update.created).isTrue()
        assertThat(update.template.name).isEqualTo(".env.example")
        val text = VfsUtilCore.loadText(update.template)
        assertThat(text).isEqualTo("LOCAL=\nDB_PASSWORD=\nAPI_KEY=\nConnectionStrings__Default=\n")
        assertNoSecretValues(text)
        assertThat(DotEnvTemplateFiles.updateTemplate(project, directory, keys).added).isEmpty()
    }

    fun `test update keeps comments, order, placeholders and removed keys and appends new keys`() {
        myFixture.addFileToProject(".env.template", "# App\nPORT=3000\nREMOVED_FROM_ENV=\n# DB_PASSWORD=\n")
        // The action, from the editor of a .env file
        myFixture.configureByText(".env", "PORT=8080\nDB_PASSWORD=dev-pass\nNEW_KEY=secret-ish\n")
        myFixture.testAction(UpdateDotEnvTemplateAction())
        val template = myFixture.findFileInTempDir(".env.template")
        val text = FileDocumentManager.getInstance().getDocument(template)!!.text
        assertThat(text).isEqualTo("# App\nPORT=3000\nREMOVED_FROM_ENV=\n# DB_PASSWORD=\nNEW_KEY=\nAPI_KEY=\nConnectionStrings__Default=\n")
        assertNoSecretValues(text)
        assertThat(text).doesNotContain("secret-ish", "8080")
        assertNull(myFixture.findFileInTempDir(".env.example"))
    }

    // 4. Create .env from the template

    fun `test create binds keys that are secrets and copies placeholders, asking before replacing`() {
        val template = myFixture.addFileToProject(
            ".env.example",
            "# Database\nDB_PASSWORD=\nAPI_KEY=change-me\nPORT=3000\nOTHER=\n# BACKEND_ONLY is in a subfolder, not bound\nBACKEND_ONLY=\n",
        ).virtualFile
        val created = CreateDotEnvFromTemplateAction.create(project, template, ".env.local") { error("nothing to replace") }!!
        val text = VfsUtilCore.loadText(created)
        assertThat(text).isEqualTo(
            "# Database\nDB_PASSWORD= # infisical://DB_PASSWORD\nAPI_KEY= # infisical://API_KEY\nPORT=3000\nOTHER=\n" +
                "# BACKEND_ONLY is in a subfolder, not bound\nBACKEND_ONLY=\n",
        )
        assertNoSecretValues(text)
        // The template itself is unchanged
        assertThat(VfsUtilCore.loadText(template)).doesNotContain("infisical://")

        // An existing file is replaced only when confirmed
        val existing = myFixture.addFileToProject(".env", "MINE=keep\n").virtualFile
        assertNull(CreateDotEnvFromTemplateAction.create(project, template, ".env") { false })
        assertThat(FileDocumentManager.getInstance().getDocument(existing)!!.text).isEqualTo("MINE=keep\n")
        assertNotNull(CreateDotEnvFromTemplateAction.create(project, template, ".env") { true })
        assertThat(FileDocumentManager.getInstance().getDocument(existing)!!.text).startsWith("# Database\nDB_PASSWORD= # infisical://DB_PASSWORD\n")
    }
}
