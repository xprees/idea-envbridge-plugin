package cz.xprees.secrets.core.settings

import com.intellij.openapi.components.BaseState
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.SimplePersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.StoragePathMacros
import com.intellij.openapi.components.service
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.project.Project
import com.intellij.util.messages.Topic
import cz.xprees.secrets.core.envspec.EnvFileNames
import cz.xprees.secrets.core.resolve.ProjectTrust
import org.jetbrains.annotations.TestOnly

/**
 * The project binding chosen in the IDE: which connection, project, environment and folder references fall back to, and the
 * rest of this project's EnvBridge settings (terminal, production environments, `.env` file names). IDs and slugs only, no
 * secrets. Anything left empty comes from the provider's project file (`.infisical.yaml`) or the provider's defaults.
 *
 * Every field steers what is resolved, so the state lives in the **product workspace file** (`<IDE config>/workspace/<id>.xml`),
 * which belongs to this machine and isn't part of the project, not in `.idea/workspace.xml`, which a repository can
 * force-commit to choose a victim's terminal references or switch the production guard off. Older versions kept it in
 * `.idea/workspace.xml` ([LegacyProjectSecretsSettings]): that state is imported once, and only once the project is trusted
 * ([importLegacyState]).
 */
@Service(Service.Level.PROJECT)
@State(name = "EnvBridgeProject", storages = [Storage(StoragePathMacros.PRODUCT_WORKSPACE_FILE)])
class ProjectSecretsSettings(private val project: Project) :
    SimplePersistentStateComponent<ProjectSecretsSettings.ProjectState>(ProjectState()) {

    class ProjectState : BaseState() {
        var connectionId by string()
        var projectId by string()

        /** The environment picked in the IDE; wins over the project file's branch mapping and default. */
        var environment by string()
        var path by string()

        /** Whether the provider's project file (`.infisical.yaml`) is read at all. */
        var useProjectFile by property(true)

        /**
         * When a project is bound: whether only that project may be used (references naming another project or connection are
         * refused, and the tool window shows only the bound project). Has no effect while nothing is bound.
         */
        var restrictToBoundProject by property(true)

        /**
         * This project's production environments (comma-separated slugs), in addition to the name pattern of the settings
         * (see [cz.xprees.secrets.core.resolve.ProdGuard]).
         */
        var productionEnvironments by string()

        /**
         * Environment -> `.env.[suffix]` file names, one row per line (`prod = production, live`), overriding the built-in aliases
         * for that environment (see [cz.xprees.secrets.core.envspec.EnvFileNames]); empty: the built-in aliases only.
         */
        var envFileSuffixes by string()

        /** Whether new terminal tabs of this project get secrets (opt-in). */
        var terminalEnabled by property(false)

        /**
         * What new terminal tabs get: one per line, a scope import (a reference whose last segment is `*`) or `NAME=<reference>`.
         * Null (or blank): every secret of the bound environment, written for the bound provider (see `TerminalSecrets.references`).
         */
        var terminalReferences by string()

        /** Whether the state older versions kept in `.idea/workspace.xml` was dealt with (imported or empty) in a trusted project. */
        var legacyImported by property(false)
    }

    /** Set once the legacy state needs no more looking at in this session. */
    @Volatile
    private var legacyChecked = false

    /**
     * Changes the state (BaseState property setters count the modification, so it gets saved) and tells listeners that the
     * binding may have changed.
     */
    fun update(block: ProjectState.() -> Unit) {
        state.block()
        if (!project.isDisposed) project.messageBus.syncPublisher(BINDING_TOPIC).bindingChanged()
    }

    /**
     * Imports the state older versions kept in `.idea/workspace.xml` ([LegacyProjectSecretsSettings]) once, and clears it there.
     * Only in a trusted project: until then that state is never honoured, since an untrusted repository may have committed it.
     * Fields already set here win (they were set on this machine). Returns whether anything was imported.
     */
    @Synchronized
    fun importLegacyState(): Boolean {
        if (legacyChecked || project.isDisposed) return false
        val current = state
        if (current.legacyImported) {
            legacyChecked = true
            return false
        }
        if (!ProjectTrust.isTrusted(project)) return false
        val legacy = LegacyProjectSecretsSettings.getInstance(project)
        val old = legacy.state
        val defaults = ProjectState()
        var imported = false
        fun <T> take(read: ProjectState.() -> T, legacyValue: T, write: ProjectState.(T) -> Unit) {
            if (current.read() == defaults.read() && legacyValue != defaults.read()) {
                current.write(legacyValue)
                imported = true
            }
        }
        take({ connectionId }, old.connectionId) { connectionId = it }
        take({ projectId }, old.projectId) { projectId = it }
        take({ environment }, old.environment) { environment = it }
        take({ path }, old.path) { path = it }
        take({ useProjectFile }, old.useProjectFile) { useProjectFile = it }
        take({ restrictToBoundProject }, old.restrictToBoundProject) { restrictToBoundProject = it }
        take({ productionEnvironments }, old.productionEnvironments) { productionEnvironments = it }
        take({ envFileSuffixes }, old.envFileSuffixes) { envFileSuffixes = it }
        take({ terminalEnabled }, old.terminalEnabled) { terminalEnabled = it }
        take({ terminalReferences }, old.terminalReferences) { terminalReferences = it }
        current.legacyImported = true
        legacy.clear()
        legacyChecked = true
        if (imported) {
            LOG.info("EnvBridge: moved this project's settings from .idea/workspace.xml to the IDE's own workspace file")
            if (!project.isDisposed) project.messageBus.syncPublisher(BINDING_TOPIC).bindingChanged()
        }
        return imported
    }

    private fun importLegacyIfNeeded() {
        if (!legacyChecked) importLegacyState()
    }

    /** Forgets that the legacy state was dealt with, as on a machine that never ran this version: for tests. */
    @TestOnly
    @Synchronized
    internal fun forgetLegacyImportForTests() {
        state.legacyImported = false
        legacyChecked = false
    }

    /** The slugs of this project's own production environments (in addition to the name pattern), possibly empty. */
    fun productionEnvironments(): Set<String> = parseEnvironments(state.productionEnvironments.orEmpty())

    /** How this project's environments and `.env.[name]` file names map to each other (its table over the built-in aliases). */
    fun envFileNames(): EnvFileNames = state.envFileSuffixes?.takeIf { it.isNotBlank() }?.let { EnvFileNames(EnvFileNames.parse(it)) } ?: EnvFileNames.DEFAULT

    fun interface BindingListener {
        fun bindingChanged()
    }

    companion object {
        private val LOG = logger<ProjectSecretsSettings>()

        /** Project-level topic: the binding (connection, project, environment, folder) may have changed. */
        @JvmField
        val BINDING_TOPIC: Topic<BindingListener> = Topic.create("EnvBridge binding", BindingListener::class.java)

        /** The settings; in a trusted project, the state older versions kept in `.idea/workspace.xml` is imported first (once). */
        fun getInstance(project: Project): ProjectSecretsSettings = project.service<ProjectSecretsSettings>().also { it.importLegacyIfNeeded() }

        /** "prod, live" -> {prod, live}. */
        fun parseEnvironments(text: String): Set<String> = text.split(',', ' ', ';').map(String::trim).filter(String::isNotEmpty).toSet()
    }
}

/**
 * The project state older versions kept in `.idea/workspace.xml`. A repository can commit that file, so nothing here is used
 * directly: [ProjectSecretsSettings.importLegacyState] copies it once into the product workspace file when the project is
 * trusted, and clears it here.
 */
@Service(Service.Level.PROJECT)
@State(name = "SecretsForInfisicalProject", storages = [Storage(StoragePathMacros.WORKSPACE_FILE)])
class LegacyProjectSecretsSettings : SimplePersistentStateComponent<LegacyProjectSecretsSettings.LegacyState>(LegacyState()) {

    /** The fields of the old `SecretsForInfisicalProject` component, as older versions wrote them. */
    class LegacyState : BaseState() {
        var connectionId by string()
        var projectId by string()
        var environment by string()
        var path by string()
        var useProjectFile by property(true)
        var restrictToBoundProject by property(true)
        var productionEnvironments by string()
        var envFileSuffixes by string()
        var terminalEnabled by property(false)
        var terminalReferences by string()
    }

    /** Resets every field (the setters count the change, so the emptied component is saved and the values leave the file). */
    fun clear() {
        state.apply {
            connectionId = null
            projectId = null
            environment = null
            path = null
            useProjectFile = true
            restrictToBoundProject = true
            productionEnvironments = null
            envFileSuffixes = null
            terminalEnabled = false
            terminalReferences = null
        }
    }

    companion object {
        fun getInstance(project: Project): LegacyProjectSecretsSettings = project.service()
    }
}
