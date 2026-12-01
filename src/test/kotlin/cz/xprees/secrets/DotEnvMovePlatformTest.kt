package cz.xprees.secrets

import com.intellij.openapi.command.undo.UndoManager
import com.intellij.openapi.fileEditor.impl.text.TextEditorProvider
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.editor.DotEnvMove
import cz.xprees.secrets.editor.DotEnvMove.Action
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import org.assertj.core.api.Assertions.assertThat

/** *Move File to Secret Manager…* against a fake Infisical: the plan, the writes, the references, and what stops a move. */
class DotEnvMovePlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        connection = SecretConnection(
            "dotenv-move-${System.nanoTime()}", InfisicalProvider.ID, "Test", mock.baseUrl, InfisicalAuthMethods.MACHINE_IDENTITY,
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
            SecretsAppSettings.getInstance().state.readOnly = false
            CredentialVault.removeAll(connection.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET))
            SecretsAppSettings.getInstance().setConnections(emptyList())
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun scope(environment: String = "dev", path: String = "/") = SecretScope("p1", environment, path)

    private fun reference(key: String, environment: String = "dev") = KeysIndex.getInstance(project).current()!!.reference(key, "/", environment)

    private fun plan(environment: String = "dev"): List<DotEnvMove.Item> =
        DotEnvMove.plan(DotEnvMove.candidates(project, myFixture.editor.document.text), DotEnvMove.existing(connection, scope(environment)))

    private fun move(items: List<DotEnvMove.Item>, environment: String = "dev", confirm: (String) -> Boolean = { true }) =
        DotEnvMove.move(project, myFixture.editor.document, connection, scope(environment), items, confirm)

    fun `test only plaintext lines are moved, with the value a launch loads`() {
        myFixture.configureByText(
            ".env",
            "# comment\nQUOTED=\"two words\"\nPLAIN=x # note\nREF=infisical://API_KEY\nBOUND=fallback # infisical://DB_PASSWORD\nEMPTY=\nPLAIN=last\n",
        )
        assertThat(DotEnvMove.candidates(project, myFixture.editor.document.text))
            .containsExactly(DotEnvMove.Candidate("QUOTED", "two words"), DotEnvMove.Candidate("PLAIN", "last"))
        assertThat(DotEnvMove.canMove(".env.production")).isTrue()
        assertThat(DotEnvMove.canMove(".env.example")).isFalse()
        assertThat(DotEnvMove.canMove(".env.sample")).isFalse()
        // Defaults files hold no environment's values (dotenv-flow's .env.defaults, varlock's .env.schema)
        assertThat(DotEnvMove.canMove(".env.defaults")).isFalse()
        assertThat(DotEnvMove.canMove(".env.schema")).isFalse()
        assertThat(DotEnvMove.canMove("environment.ts")).isFalse()
    }

    fun `test the environment comes from the file name, with the built-in aliases`() {
        val environments = KeysIndex.getInstance(project).current()!!.environmentNames
        assertThat(environments).contains("dev", "prod")
        assertThat(DotEnvMove.environmentForFile(".env.production", environments)).isEqualTo("prod")
        assertThat(DotEnvMove.environmentForFile(".env.prod.local", environments)).isEqualTo("prod")
        assertThat(DotEnvMove.environmentForFile(".env.development", environments)).isEqualTo("dev")
        assertThat(DotEnvMove.environmentForFile("production.env", environments)).isEqualTo("prod")
        assertThat(DotEnvMove.environmentForFile(".env", environments)).isNull()
        assertThat(DotEnvMove.environmentForFile(".env.local", environments)).isNull()
        assertThat(DotEnvMove.environmentForFile(".env.staging", environments)).isNull()
        assertThat(DotEnvMove.environmentForFile(".env.staging", listOf("dev", "stage"))).isEqualTo("stage")
        assertThat(DotEnvMove.environmentForFile(".env.example", environments)).isNull()
        // The project's table, as the editor and launches use it
        val names = cz.xprees.secrets.core.envspec.EnvFileNames(mapOf("prod" to listOf("live")))
        assertThat(DotEnvMove.environmentForFile(".env.live", environments, names)).isEqualTo("prod")
        assertThat(DotEnvMove.environmentForFile(".env.production", environments, names)).isNull()
    }

    fun `test create, overwrite and skip, then references in one undoable change`() {
        val original = "# comment\nNEW_KEY=\"new value\"\nDB_PASSWORD=local-pass\nAPI_KEY=dev-key\nUNTICKED=keep-me\nREF=infisical://API_KEY\n"
        myFixture.configureByText(".env", original)
        val plan = plan()
        assertThat(plan.map { Triple(it.key, it.action, it.selected) }).containsExactly(
            Triple("NEW_KEY", Action.CREATE, true),
            // A different value exists: offered, but only overwritten when ticked
            Triple("DB_PASSWORD", Action.OVERWRITE, false),
            Triple("API_KEY", Action.SAME, true),
            Triple("UNTICKED", Action.CREATE, true),
        )
        val chosen = plan.map {
            when (it.key) {
                "DB_PASSWORD" -> it.copy(selected = true)
                "UNTICKED" -> it.copy(selected = false)
                else -> it
            }
        }
        val report = move(chosen)

        assertThat(report.refused).isNull()
        assertThat(report.failed).isEmpty()
        assertThat(report.moved).containsExactlyInAnyOrder("NEW_KEY", "DB_PASSWORD", "API_KEY")
        assertThat(mock.created).containsEntry("dev:/:NEW_KEY", "new value").doesNotContainKey("dev:/:UNTICKED")
        assertThat(mock.updated).containsEntry("dev:/:DB_PASSWORD", "local-pass")
        // The same value needs no write
        assertThat(mock.requests.filter { it.path.endsWith("/API_KEY") && it.method != "GET" }).isEmpty()
        assertThat(myFixture.editor.document.text).isEqualTo(
            "# comment\nNEW_KEY= # ${reference("NEW_KEY")}\nDB_PASSWORD= # ${reference("DB_PASSWORD")}\nAPI_KEY= # ${reference("API_KEY")}\n" +
                "UNTICKED=keep-me\nREF=infisical://API_KEY\n",
        )
        assertThat(myFixture.editor.document.text).doesNotContain("new value").doesNotContain("local-pass").doesNotContain("dev-key")

        // One undo brings every value back
        val textEditor = TextEditorProvider.getInstance().getTextEditor(myFixture.editor)
        assertThat(UndoManager.getInstance(project).isUndoAvailable(textEditor)).isTrue()
        UndoManager.getInstance(project).undo(textEditor)
        assertThat(myFixture.editor.document.text).isEqualTo(original)
    }

    fun `test a partial failure replaces only the lines that were written`() {
        myFixture.configureByText(".env", "FIRST_KEY=one\nREFUSED_KEY=two\nTHIRD_KEY=three\n")
        mock.refusedKeys += "REFUSED_KEY"
        val report = move(plan())

        assertThat(report.moved).containsExactlyInAnyOrder("FIRST_KEY", "THIRD_KEY")
        assertThat(report.failed.keys).containsExactly("REFUSED_KEY")
        assertThat(report.failed.getValue("REFUSED_KEY")).isNotBlank()
        assertThat(mock.created.keys).containsExactlyInAnyOrder("dev:/:FIRST_KEY", "dev:/:THIRD_KEY")
        assertThat(myFixture.editor.document.text).isEqualTo(
            "FIRST_KEY= # ${reference("FIRST_KEY")}\nREFUSED_KEY=two\nTHIRD_KEY= # ${reference("THIRD_KEY")}\n",
        )
    }

    fun `test a change request leaves the line as it is`() {
        myFixture.configureByText(".env", "NEEDS_APPROVAL=x\n")
        mock.requireApproval = true
        val report = move(plan())
        assertThat(report.pending).containsExactly("NEEDS_APPROVAL")
        assertThat(report.moved).isEmpty()
        assertThat(myFixture.editor.document.text).isEqualTo("NEEDS_APPROVAL=x\n")
    }

    fun `test read-only writes nothing`() {
        myFixture.configureByText(".env", "NEW_KEY=x\n")
        val items = plan()
        SecretsAppSettings.getInstance().state.readOnly = true
        assertThat(DotEnvMove.refusal(connection)).isNotNull()
        val report = move(items)
        assertThat(report.refused).isNotNull()
        assertThat(mock.created).isEmpty()
        assertThat(mock.requests.filter { it.method == "POST" && it.path.startsWith("/api/v4/secrets") }).isEmpty()
        assertThat(myFixture.editor.document.text).isEqualTo("NEW_KEY=x\n")
    }

    fun `test a production environment needs a confirmation`() {
        myFixture.configureByText(".env.production", "NEW_KEY=x\nDB_PASSWORD=prod-pass\n")
        val environment = DotEnvMove.environmentForFile(".env.production", KeysIndex.getInstance(project).current()!!.environmentNames)!!
        assertThat(environment).isEqualTo("prod")
        val items = plan(environment)
        assertThat(items.map { it.key to it.action }).containsExactly("NEW_KEY" to Action.CREATE, "DB_PASSWORD" to Action.SAME)

        val asked = mutableListOf<String>()
        val declined = move(items, environment) { asked += it; false }
        assertThat(asked).containsExactly("prod")
        assertThat(declined.refused).isNotNull()
        assertThat(mock.created).isEmpty()
        assertThat(myFixture.editor.document.text).isEqualTo("NEW_KEY=x\nDB_PASSWORD=prod-pass\n")

        val confirmed = move(items, environment) { true }
        assertThat(confirmed.moved).containsExactlyInAnyOrder("NEW_KEY", "DB_PASSWORD")
        assertThat(mock.created).containsEntry("prod:/:NEW_KEY", "x")
        assertThat(reference("NEW_KEY", "prod")).contains("prod")
        assertThat(myFixture.editor.document.text).isEqualTo(
            "NEW_KEY= # ${reference("NEW_KEY", "prod")}\nDB_PASSWORD= # ${reference("DB_PASSWORD", "prod")}\n",
        )

        // With the guard off, no question
        SecretsAppSettings.getInstance().state.prodGuardEnabled = false
        try {
            myFixture.configureByText(".env.prod", "OTHER_KEY=y\n")
            move(plan(environment), environment) { error("not asked") }
            assertThat(mock.created).containsEntry("prod:/:OTHER_KEY", "y")
        } finally {
            SecretsAppSettings.getInstance().state.prodGuardEnabled = true
        }
    }

    fun `test the actions are registered and only offered where they apply`() {
        val move = com.intellij.openapi.actionSystem.ActionManager.getInstance().getAction("cz.xprees.secrets.MoveDotEnvToSecretManager")
        val compare = com.intellij.openapi.actionSystem.ActionManager.getInstance().getAction("cz.xprees.secrets.CompareEnvFiles")
        assertNotNull(move)
        assertNotNull(compare)
        fun presentation(action: com.intellij.openapi.actionSystem.AnAction, name: String): com.intellij.openapi.actionSystem.Presentation {
            val file = myFixture.configureByText(name, "A=1\n").virtualFile
            val context = com.intellij.openapi.actionSystem.impl.SimpleDataContext.builder()
                .add(com.intellij.openapi.actionSystem.CommonDataKeys.PROJECT, project)
                .add(com.intellij.openapi.actionSystem.CommonDataKeys.VIRTUAL_FILE, file)
                .build()
            val event = com.intellij.openapi.actionSystem.AnActionEvent.createEvent(
                context, null, com.intellij.openapi.actionSystem.ActionPlaces.EDITOR_POPUP, com.intellij.openapi.actionSystem.ActionUiKind.POPUP, null,
            )
            action.update(event)
            return event.presentation
        }
        assertThat(presentation(move, ".env").let { it.isVisible && it.isEnabled }).isTrue()
        assertThat(presentation(move, ".env.example").isVisible).isFalse()
        assertThat(presentation(move, "notes.txt").isVisible).isFalse()
        assertThat(presentation(compare, ".env.example").isEnabledAndVisible).isTrue()
        assertThat(presentation(compare, "notes.txt").isEnabledAndVisible).isFalse()
        SecretsAppSettings.getInstance().state.readOnly = true
        assertThat(presentation(move, ".env").let { it.isVisible && !it.isEnabled }).isTrue()
    }

    fun `test a subfolder target`() {
        myFixture.configureByText(".env", "BACKEND_ONLY=b\nNEW_KEY=n\n")
        val items = DotEnvMove.plan(DotEnvMove.candidates(project, myFixture.editor.document.text), DotEnvMove.existing(connection, scope(path = "/backend")))
        assertThat(items.map { it.key to it.action }).containsExactly("BACKEND_ONLY" to Action.SAME, "NEW_KEY" to Action.CREATE)
        DotEnvMove.move(project, myFixture.editor.document, connection, scope(path = "/backend"), items) { true }
        assertThat(mock.created).containsEntry("dev:/backend:NEW_KEY", "n")
        val snapshot = KeysIndex.getInstance(project).current()!!
        assertThat(myFixture.editor.document.text).isEqualTo(
            "BACKEND_ONLY= # ${snapshot.reference("BACKEND_ONLY", "/backend", "dev")}\nNEW_KEY= # ${snapshot.reference("NEW_KEY", "/backend", "dev")}\n",
        )
    }
}
