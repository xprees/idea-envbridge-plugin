package cz.xprees.secrets

import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.Presentation
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.ui.TestDialog
import com.intellij.openapi.ui.TestDialogManager
import com.intellij.openapi.util.Disposer
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.TestActionEvent
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.auth.CredentialVault
import cz.xprees.secrets.core.model.ProviderEnvironment
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.infisical.InfisicalAuthMethods
import cz.xprees.secrets.infisical.InfisicalProvider
import cz.xprees.secrets.ui.EnvironmentSwitch
import cz.xprees.secrets.ui.toolwindow.ConnectionNode
import cz.xprees.secrets.ui.toolwindow.EnvironmentNode
import cz.xprees.secrets.ui.toolwindow.ProjectNode
import cz.xprees.secrets.ui.toolwindow.SecretLocation
import cz.xprees.secrets.ui.toolwindow.SecretsToolWindowPanel
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import java.awt.event.InputEvent
import java.awt.event.MouseEvent
import javax.swing.tree.DefaultTreeModel
import javax.swing.tree.TreePath

/**
 * Switching, creating, editing and deleting environments from the tool window: a double-click binds the project to an
 * environment (asking for another project or connection, never toggling the node), the environment actions follow the provider's
 * capabilities, and renames keep the binding.
 */
class EnvironmentToolWindowPlatformTest : BasePlatformTestCase() {
    private lateinit var mock: MockInfisical
    private lateinit var connection: SecretConnection
    private val connections = mutableListOf<SecretConnection>()

    override fun setUp() {
        super.setUp()
        mock = MockInfisical()
        // A third environment that isn't production, so switching to it asks nothing
        mock.environments["e3"] = "staging" to "Staging"
        connection = infisical("Test")
        ProjectSecretsSettings.getInstance(project).update {
            connectionId = connection.id
            projectId = "p1"
            environment = "dev"
            path = "/backend"
            useProjectFile = false
            restrictToBoundProject = true
        }
        SecretsService.getInstance().invalidate()
    }

    override fun tearDown() {
        try {
            TestDialogManager.setTestDialog(TestDialog.DEFAULT)
            connections.forEach { CredentialVault.removeAll(it.id, listOf(InfisicalAuthMethods.OPTION_CLIENT_SECRET)) }
            SecretsAppSettings.getInstance().setConnections(emptyList())
            SecretsAppSettings.getInstance().state.readOnly = false
            ProjectSecretsSettings.getInstance(project).update {
                connectionId = null; projectId = null; environment = null; path = null; useProjectFile = true; restrictToBoundProject = true
                productionEnvironments = null
            }
            SecretsService.getInstance().invalidate()
            mock.close()
        } finally {
            super.tearDown()
        }
    }

    private fun infisical(name: String, method: String = InfisicalAuthMethods.MACHINE_IDENTITY): SecretConnection {
        val connection = SecretConnection(
            "env-${System.nanoTime()}", InfisicalProvider.ID, name, mock.baseUrl, method,
            mapOf(InfisicalAuthMethods.OPTION_CLIENT_ID to mock.clientId),
        )
        CredentialVault.set(connection.id, CredentialVault.secretOptionSlot(InfisicalAuthMethods.OPTION_CLIENT_SECRET), mock.clientSecret)
        connections += connection
        SecretsAppSettings.getInstance().setConnections(connections.toList())
        return connection
    }

    private fun panel(): SecretsToolWindowPanel = SecretsToolWindowPanel(project).also {
        Disposer.register(testRootDisposable, it)
        it.tree.setSize(800, 2000)
    }

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 15_000
        while (!condition() && System.currentTimeMillis() < deadline) {
            PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
            Thread.sleep(20)
        }
        assertTrue("timed out waiting for $what", condition())
    }

    private fun selected(panel: SecretsToolWindowPanel) = panel.tree.selectionPath?.lastPathComponent

    /** Loads the tree down to [connection] › Shop and returns the environment [slug] (selecting it). */
    private fun environment(panel: SecretsToolWindowPanel, slug: String, connection: SecretConnection = this.connection): EnvironmentNode {
        panel.select(SecretLocation(connection.id, "p1", slug, "/", null), expand = false)
        waitUntil("environment $slug") { (selected(panel) as? EnvironmentNode)?.let { it.environment.slug == slug && it.connection.id == connection.id } == true }
        return selected(panel) as EnvironmentNode
    }

    /**
     * The second click of a double-click on [node] (the first one selected it): press, release and click with a click count of 2,
     * dispatched to the tree as the user makes them. Returns the events, to see which were consumed before the tree UI saw them.
     * A headless test can't run the tree UI's own press handling (it asks the toolkit for the menu shortcut key): an event that
     * reaches it ends in a HeadlessException, which is taken as "the tree UI got it".
     */
    private fun doubleClick(panel: SecretsToolWindowPanel, node: Any): List<Pair<MouseEvent, Boolean>> {
        val tree = panel.tree
        val path = TreePath((node as javax.swing.tree.DefaultMutableTreeNode).path)
        tree.selectionPath = path
        val bounds = tree.getPathBounds(path)!!
        val x = bounds.x + bounds.width / 2
        val y = bounds.y + bounds.height / 2
        return listOf(MouseEvent.MOUSE_PRESSED, MouseEvent.MOUSE_RELEASED, MouseEvent.MOUSE_CLICKED).map { id ->
            val event = MouseEvent(tree, id, System.currentTimeMillis(), InputEvent.BUTTON1_DOWN_MASK, x, y, 2, false, MouseEvent.BUTTON1)
            val reachedTreeUi = try {
                tree.dispatchEvent(event)
                false
            } catch (_: java.awt.HeadlessException) {
                true
            }
            event to reachedTreeUi
        }
    }

    private fun state() = ProjectSecretsSettings.getInstance(project).state

    private fun update(panel: SecretsToolWindowPanel, action: AnAction): Presentation {
        val event = TestActionEvent.createTestEvent(action)
        action.update(event)
        return event.presentation
    }

    // ---- Switching ---------------------------------------------------------------------------------------------------

    fun `test a double-click switches the environment of the bound project directly, without expanding it`() {
        val panel = panel()
        val staging = environment(panel, "staging")
        assertThat(staging.bound).isFalse()
        assertThat(panel.tree.isExpanded(TreePath(staging.path))).isFalse()

        // TestDialog.DEFAULT fails on any dialog: within the bound project nothing is asked
        val events = doubleClick(panel, staging)
        // The second press and release never reach the tree UI, which would expand the node
        assertThat(events.filter { (e, _) -> e.id != MouseEvent.MOUSE_CLICKED }).allMatch { (e, reached) -> e.isConsumed && !reached }
        assertThat(state().environment).isEqualTo("staging")
        assertThat(state().connectionId).isEqualTo(connection.id)
        assertThat(state().projectId).isEqualTo("p1")
        assertThat(state().path).describedAs("the folder stays, as with the status bar").isEqualTo("/backend")

        // The tree is built again with the new binding: the environment is selected, marked bound, and still collapsed
        waitUntil("the rebuilt tree selects staging") { (selected(panel) as? EnvironmentNode)?.let { it.environment.slug == "staging" && it.bound } == true }
        val rebuilt = selected(panel) as EnvironmentNode
        assertThat(panel.tree.isExpanded(TreePath(rebuilt.path))).isFalse()
    }

    fun `test a double-click on the bound environment changes nothing, and other nodes still expand on a double-click`() {
        val panel = panel()
        val dev = environment(panel, "dev")
        assertThat(dev.bound).isTrue()
        val events = doubleClick(panel, dev)
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
        assertThat(events.first { it.first.id == MouseEvent.MOUSE_PRESSED }.let { (e, reached) -> e.isConsumed && !reached }).isTrue()
        assertThat(state().environment).isEqualTo("dev")
        assertThat(panel.tree.isExpanded(TreePath(dev.path))).describedAs("no toggle on an environment").isFalse()

        // The project node: the second press goes to the tree UI as before (which toggles it), nothing is switched
        val shop = dev.parent as ProjectNode
        val press = doubleClick(panel, shop).first { it.first.id == MouseEvent.MOUSE_PRESSED }
        assertThat(press.first.isConsumed).isFalse()
        assertThat(press.second).describedAs("handed to the tree UI").isTrue()
        assertThat(state().environment).isEqualTo("dev")
    }

    fun `test a double-click in another connection asks first, then binds connection, project and environment together`() {
        val other = infisical("Other")
        ProjectSecretsSettings.getInstance(project).update { restrictToBoundProject = false }
        val panel = panel()
        val staging = environment(panel, "staging", other)
        assertThat(staging.bound).isFalse()

        val asked = mutableListOf<String>()
        TestDialogManager.setTestDialog { message -> asked += message; Messages.CANCEL }
        doubleClick(panel, staging)
        assertThat(asked).singleElement().asString().contains("Bind this project to Shop / Staging?")
        assertThat(state().connectionId).describedAs("cancelled").isEqualTo(connection.id)
        assertThat(state().environment).isEqualTo("dev")

        TestDialogManager.setTestDialog { message -> asked += message; Messages.OK }
        panel.useEnvironment(staging)
        assertThat(asked).hasSize(2)
        assertThat(state().connectionId).isEqualTo(other.id)
        assertThat(state().projectId).isEqualTo("p1")
        assertThat(state().environment).isEqualTo("staging")
        assertThat(state().path).describedAs("the old project's folder is dropped").isNull()
        waitUntil("the rebuilt tree selects the other connection's staging") {
            (selected(panel) as? EnvironmentNode)?.let { it.connection.id == other.id && it.environment.slug == "staging" && it.bound } == true
        }

        // Production in another connection: the same question says so
        val prod = environment(panel, "prod", connection)
        panel.useEnvironment(prod)
        assertThat(asked.last()).contains("Bind this project to Shop / Production?").contains("looks like a production environment")
        assertThat(state().connectionId).isEqualTo(connection.id)
        assertThat(state().environment).isEqualTo("prod")
    }

    fun `test switching to production asks first, in the tool window and the status bar alike`() {
        val panel = panel()
        val prod = environment(panel, "prod")
        val asked = mutableListOf<String>()
        TestDialogManager.setTestDialog { message -> asked += message; Messages.CANCEL }
        panel.useEnvironment(prod)
        assertThat(asked).singleElement().asString().contains("looks like a production environment")
        assertThat(state().environment).isEqualTo("dev")
        // The status bar's switcher goes the same way
        assertThat(EnvironmentSwitch.switchEnvironment(project, "prod")).isFalse()
        assertThat(asked).hasSize(2)

        TestDialogManager.setTestDialog { Messages.OK }
        panel.useEnvironment(prod)
        assertThat(state().environment).isEqualTo("prod")

        // With the guard off nothing is asked (DEFAULT would fail)
        TestDialogManager.setTestDialog(TestDialog.DEFAULT)
        SecretsAppSettings.getInstance().state.prodGuardEnabled = false
        try {
            assertThat(EnvironmentSwitch.switchEnvironment(project, "dev")).isTrue()
            assertThat(EnvironmentSwitch.switchEnvironment(project, "prod")).isTrue()
        } finally {
            SecretsAppSettings.getInstance().state.prodGuardEnabled = true
        }
    }

    // ---- Actions by capability ---------------------------------------------------------------------------------------

    fun `test the environment actions follow the provider's capabilities and Read-only`() {
        val panel = panel()
        val dev = environment(panel, "dev")
        val shop = dev.parent as ProjectNode

        panel.tree.selectionPath = TreePath(dev.path)
        assertThat(update(panel, panel.editEnvironmentAction).let { it.isVisible && it.isEnabled }).isTrue()
        assertThat(update(panel, panel.deleteEnvironmentAction).let { it.isVisible && it.isEnabled }).isTrue()
        assertThat(update(panel, panel.newEnvironmentAction).isVisible).isTrue()
        assertThat(update(panel, panel.useEnvironmentAction).let { it.isVisible && !it.isEnabled }).describedAs("already in use").isTrue()
        // F4 / Shift+F6 (Edit Secret's shortcuts) edit the environment
        update(panel, panel.editSecretAction).let { assertThat(it.text).isEqualTo("Edit Environment…"); assertThat(it.isEnabled).isTrue() }

        panel.tree.selectionPath = TreePath(shop.path)
        assertThat(update(panel, panel.newEnvironmentAction).let { it.isVisible && it.isEnabled }).isTrue()
        assertThat(update(panel, panel.editEnvironmentAction).isVisible).isFalse()
        assertThat(update(panel, panel.deleteEnvironmentAction).isVisible).isFalse()
        assertThat(update(panel, panel.useEnvironmentAction).isVisible).isFalse()

        // Read-only: still listed, turned off
        SecretsAppSettings.getInstance().state.readOnly = true
        try {
            update(panel, panel.newEnvironmentAction).let { assertThat(it.isVisible).isTrue(); assertThat(it.isEnabled).isFalse() }
            panel.tree.selectionPath = TreePath(dev.path)
            update(panel, panel.editEnvironmentAction).let { assertThat(it.isVisible).isTrue(); assertThat(it.isEnabled).isFalse() }
            update(panel, panel.deleteEnvironmentAction).let { assertThat(it.isVisible).isTrue(); assertThat(it.isEnabled).isFalse() }
        } finally {
            SecretsAppSettings.getInstance().state.readOnly = false
        }

        // A connection that can't change environments (Infisical over OAuth: secrets:read only): none of them is offered
        val oauth = SecretConnection("oauth-${System.nanoTime()}", InfisicalProvider.ID, "OAuth", mock.baseUrl, InfisicalAuthMethods.OAUTH)
        val shopProject = ProviderProject("p1", "Shop", "shop", listOf(ProviderEnvironment("dev", "Development", "e1")))
        val connectionNode = ConnectionNode(oauth, true, null)
        val projectNode = ProjectNode(oauth, shopProject, false)
        val environmentNode = EnvironmentNode(oauth, shopProject, shopProject.environments.single(), false)
        val model = panel.tree.model as DefaultTreeModel
        model.insertNodeInto(connectionNode, model.root as javax.swing.tree.MutableTreeNode, 0)
        model.insertNodeInto(projectNode, connectionNode, 0)
        model.insertNodeInto(environmentNode, projectNode, 0)
        panel.tree.selectionPath = TreePath(projectNode.path)
        assertThat(update(panel, panel.newEnvironmentAction).isVisible).isFalse()
        assertThat(update(panel, panel.newSecretAction).text).describedAs("no environment to create: New stays New Secret").isEqualTo("New Secret…")
        panel.tree.selectionPath = TreePath(environmentNode.path)
        assertThat(update(panel, panel.editEnvironmentAction).isVisible).isFalse()
        assertThat(update(panel, panel.deleteEnvironmentAction).isVisible).isFalse()
        assertThat(update(panel, panel.editSecretAction).isEnabled).isFalse()

        // The flags per provider
        fun flags(id: String) = SecretProvider.byId(id)!!.let { listOf(it.canCreateEnvironments, it.canRenameEnvironments, it.canDeleteEnvironments) }
        assertThat(flags("infisical")).containsExactly(true, true, true)
        assertThat(flags("doppler")).containsExactly(true, true, true)
        assertThat(flags("aws-secrets-manager").let { it[1] || it[2] }).describedAs("AWS: names, not environments to rename").isFalse()
        for (id in listOf("onepassword", "bitwarden", "bitwarden-sm", "cloudflare")) {
            SecretProvider.byId(id)?.let { assertThat(flags(id)).describedAs(id).containsExactly(false, false, false) }
        }
        SecretProvider.byId("vault")?.let { assertThat(listOf(it.canRenameEnvironments, it.canDeleteEnvironments)).containsExactly(false, false) }
    }

    fun `test New on a project creates an environment, elsewhere a secret`() {
        val panel = panel()
        val dev = environment(panel, "dev")
        val shop = dev.parent as ProjectNode

        panel.tree.selectionPath = TreePath(shop.path)
        val onProject = TestActionEvent.createTestEvent(panel.newSecretAction)
        panel.newSecretAction.update(onProject)
        assertThat(panel.createsEnvironment(onProject)).isTrue()
        assertThat(onProject.presentation.text).isEqualTo("New Environment…")
        assertThat(onProject.presentation.isEnabled).isTrue()

        panel.tree.selectionPath = TreePath(dev.path)
        val onEnvironment = TestActionEvent.createTestEvent(panel.newSecretAction)
        panel.newSecretAction.update(onEnvironment)
        assertThat(panel.createsEnvironment(onEnvironment)).isFalse()
        assertThat(onEnvironment.presentation.text).isEqualTo("New Secret…")
    }

    // ---- Infisical rename and delete ---------------------------------------------------------------------------------

    fun `test Infisical environments are renamed and deleted, read-only and OAuth refused`() {
        val service = SecretsService.getInstance()
        val staging = service.projects(connection).single().environments.single { it.slug == "staging" }
        assertThat(staging.id).isEqualTo("e3")

        val renamed = service.renameEnvironment(connection, "p1", staging, "Stage", "stage")
        assertThat(renamed).isEqualTo(ProviderEnvironment("stage", "Stage", "e3"))
        val patch = mock.requests.last { it.method == "PATCH" }
        assertThat(patch.path).isEqualTo("/api/v1/projects/p1/environments/e3")
        assertThat(patch.body).contains("\"name\":\"Stage\"").contains("\"slug\":\"stage\"")
        // The cache was dropped: the listing shows the new slug
        assertThat(service.projects(connection).single().environments.map { it.slug }).containsExactly("dev", "prod", "stage")

        assertThatThrownBy { service.renameEnvironment(connection, "p1", renamed, "Stage", "dev") }.hasMessageContaining("already exist")

        service.deleteEnvironment(connection, "p1", renamed)
        assertThat(mock.requests.last { it.method == "DELETE" }.path).isEqualTo("/api/v1/projects/p1/environments/e3")
        assertThat(mock.deletedEnvironments).containsExactly("e3")
        assertThat(service.projects(connection).single().environments.map { it.slug }).containsExactly("dev", "prod")

        fun writes() = mock.requests.count { it.method != "GET" && !it.path.contains("login") }
        val writes = writes()
        val oauth = connection.copy(id = "oauth-${System.nanoTime()}", authMethodId = InfisicalAuthMethods.OAUTH)
        val dev = ProviderEnvironment("dev", "Development", "e1")
        assertThatThrownBy { service.renameEnvironment(oauth, "p1", dev, "D", "d") }.hasMessageContaining("read-only")
        assertThatThrownBy { service.deleteEnvironment(oauth, "p1", dev) }.hasMessageContaining("read-only")
        SecretsAppSettings.getInstance().state.readOnly = true
        try {
            assertThatThrownBy { service.renameEnvironment(connection, "p1", dev, "D", "d") }.hasMessageContaining("Read-only")
            assertThatThrownBy { service.deleteEnvironment(connection, "p1", dev) }.hasMessageContaining("Read-only")
        } finally {
            SecretsAppSettings.getInstance().state.readOnly = false
        }
        assertThat(writes()).isEqualTo(writes)
    }

    fun `test the binding and the production list follow a slug rename`() {
        val settings = ProjectSecretsSettings.getInstance(project)
        settings.update { productionEnvironments = "prod, dev" }
        val dev = SecretsService.getInstance().projects(connection).single().environments.single { it.slug == "dev" }
        val renamed = SecretsService.getInstance().renameEnvironment(connection, "p1", dev, "Development", "development")
        assertThat(EnvironmentSwitch.environmentRenamed(project, connection, "p1", "dev", renamed.slug)).isTrue()
        assertThat(state().environment).isEqualTo("development")
        assertThat(state().connectionId).isEqualTo(connection.id)
        assertThat(settings.productionEnvironments()).containsExactlyInAnyOrder("prod", "development")
        assertThat(EnvironmentSwitch.isBound(project, connection, "p1", "development")).isTrue()

        // Another environment's rename leaves the binding; another project's or connection's too
        assertThat(EnvironmentSwitch.environmentRenamed(project, connection, "p1", "staging", "stage")).isFalse()
        assertThat(EnvironmentSwitch.environmentRenamed(project, infisical("Other"), "p1", "development", "x")).isFalse()
        assertThat(EnvironmentSwitch.environmentRenamed(project, connection, "p2", "development", "x")).isFalse()
        assertThat(state().environment).isEqualTo("development")
    }
}
