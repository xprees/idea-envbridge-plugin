package cz.xprees.secrets

import com.intellij.openapi.project.Project
import com.intellij.openapi.project.ProjectManager
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.ui.settings.SecretsConfigurable

/** The settings page: opened from the Welcome screen it runs against the IDE's default project. */
class SettingsWithoutProjectTest : BasePlatformTestCase() {
    fun `test settings page works for the default project`() = check(ProjectManager.getInstance().defaultProject)

    fun `test settings page works for a project`() = check(project)

    fun `test a binding to a removed connection doesn't count as a change`() {
        val settings = ProjectSecretsSettings.getInstance(project)
        settings.update { connectionId = "removed-connection"; projectId = "p1" }
        try {
            check(project)
        } finally {
            settings.update { connectionId = null; projectId = null }
        }
    }

    private fun check(project: Project) {
        val configurable = SecretsConfigurable(project)
        try {
            assertNotNull(configurable.createComponent())
            configurable.reset()
            // Nothing changed yet: Apply stays disabled
            assertFalse(configurable.isModified)
            configurable.apply()
        } finally {
            configurable.disposeUIResources()
        }
    }

    fun `test a change under the Automatic connection counts`() {
        val panel = cz.xprees.secrets.ui.settings.ProjectBindingPanel(project)
        com.intellij.ui.dsl.builder.panel { panel.build(this) }
        panel.reset()
        assertFalse(panel.isModified())
        // Automatic stays selected; typing production environments is a change to save
        panel.productionField.text = "prod, live"
        assertTrue(panel.isModified())
    }

    fun `test the env file name table is validated and stored`() {
        val settings = cz.xprees.secrets.core.settings.ProjectSecretsSettings.getInstance(project)
        try {
            val panel = cz.xprees.secrets.ui.settings.ProjectBindingPanel(project)
            com.intellij.ui.dsl.builder.panel { panel.build(this) }
            panel.reset()
            assertEquals(0, panel.fileSuffixModel.rowCount)
            panel.fileSuffixModel.addRow(cz.xprees.secrets.ui.settings.ProjectBindingPanel.FileSuffixRow("prod", "production live"))
            assertTrue(panel.isModified())
            panel.apply()
            assertEquals("prod = production, live", settings.state.envFileSuffixes)
            assertEquals(listOf("prod", "production", "live"), settings.envFileNames().suffixesFor("prod"))
            panel.reset()
            assertFalse(panel.isModified())

            // A suffix that isn't a safe file name part is refused, nothing is stored
            panel.fileSuffixModel.addRow(cz.xprees.secrets.ui.settings.ProjectBindingPanel.FileSuffixRow("dev", "../dev"))
            val error = runCatching { panel.apply() }.exceptionOrNull()
            assertTrue(error is com.intellij.openapi.options.ConfigurationException)
            assertTrue(error!!.message!!.contains("../dev"))
            assertEquals("prod = production, live", settings.state.envFileSuffixes)
        } finally {
            settings.update { envFileSuffixes = null }
        }
    }

    fun `test applying a production binding asks first and applies nothing when declined`() {
        val settings = cz.xprees.secrets.core.settings.ProjectSecretsSettings.getInstance(project)
        val asked = mutableListOf<String>()
        fun panelShowing(environment: String): cz.xprees.secrets.ui.settings.ProjectBindingPanel {
            settings.update { projectId = "p1"; this.environment = environment }
            val panel = cz.xprees.secrets.ui.settings.ProjectBindingPanel(project)
            com.intellij.ui.dsl.builder.panel { panel.build(this) }
            panel.reset()
            // Stored is dev: the panel's choice is a change to apply
            settings.update { this.environment = "dev" }
            return panel
        }
        try {
            com.intellij.openapi.ui.TestDialogManager.setTestDialog { message -> asked += message; com.intellij.openapi.ui.Messages.CANCEL }
            val declined = runCatching { panelShowing("production").apply() }.exceptionOrNull()
            assertTrue(declined is com.intellij.openapi.options.ConfigurationException)
            assertEquals(1, asked.size)
            assertTrue(asked.single().contains("production"))
            assertEquals("dev", settings.state.environment)

            com.intellij.openapi.ui.TestDialogManager.setTestDialog { message -> asked += message; com.intellij.openapi.ui.Messages.OK }
            panelShowing("production").apply()
            assertEquals("production", settings.state.environment)

            // Not production: nothing is asked
            asked.clear()
            panelShowing("staging").apply()
            assertEquals("staging", settings.state.environment)
            assertTrue(asked.isEmpty())
        } finally {
            com.intellij.openapi.ui.TestDialogManager.setTestDialog(com.intellij.openapi.ui.TestDialog.DEFAULT)
            settings.update { projectId = null; environment = null }
        }
    }
}
