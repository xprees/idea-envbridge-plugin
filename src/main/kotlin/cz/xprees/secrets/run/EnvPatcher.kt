package cz.xprees.secrets.run

import com.intellij.execution.CommonProgramRunConfigurationParameters
import com.intellij.execution.configurations.RunConfiguration
import com.intellij.execution.configurations.RunProfile
import com.intellij.openapi.extensions.ExtensionPointName
import com.intellij.openapi.externalSystem.service.execution.ExternalSystemRunConfiguration

/**
 * Reads and replaces the environment variables of one kind of run configuration. Each technology (JVM, Gradle, Maven,
 * Node.js, Python, Docker, .NET, …) contributes one; they are registered from optional plugin dependencies, so a patcher only
 * exists where its plugin is installed.
 *
 * Implementations must **never modify the given profile**: [copyWith] returns a copy, so secret values can't reach the
 * configuration the IDE stores in `workspace.xml`.
 */
interface EnvPatcher {
    /** The variables of [profile] as the user configured them, or null when this patcher does not handle it. */
    fun read(profile: RunProfile): Map<String, String>?

    /** A copy of [profile] whose variables are [envs]. */
    fun copyWith(profile: RunProfile, envs: Map<String, String>): RunProfile

    /**
     * Env files attached by a field of the configuration's own (configurations implementing `EnvFilesOptions` need nothing
     * here), as written in the configuration.
     */
    fun attachedEnvFiles(profile: RunProfile): List<String> = emptyList()

    /** Removes the files of [attachedEnvFiles] from [copy], a copy made by [copyWith]. */
    fun detachEnvFiles(copy: RunProfile) = Unit

    /**
     * The directory whose `.env` files the launched program reads by itself (the dotenv convention of Node.js tools such as
     * Nuxt, Vite and Next.js), or null when the program doesn't.
     */
    fun dotenvDirectory(profile: RunProfile): String? = null

    /**
     * The command line the launch runs in [dotenvDirectory] (an npm script's text from `package.json`, a Node.js file with its
     * arguments), so [DotenvTools] can tell which `.env` files its tool loads; null when unknown. Cheap: called from `canRun`.
     */
    fun dotenvCommand(profile: RunProfile): DotenvTools.Command? = null

    companion object {
        val EP_NAME: ExtensionPointName<EnvPatcher> = ExtensionPointName.create("cz.xprees.secrets.envPatcher")

        /**
         * Replaces the stored environment variables of [settings]' configuration with [envs]: the patcher builds a copy with them,
         * whose public XML form is read back into the stored configuration (so the IDE saves it as usual). False when no
         * patcher handles the configuration.
         */
        fun store(project: com.intellij.openapi.project.Project, settings: com.intellij.execution.RunnerAndConfigurationSettings, envs: Map<String, String>): Boolean {
            val configuration = settings.configuration
            val (patcher, _) = find(configuration) ?: return false
            val updated = patcher.copyWith(configuration, envs)
            val state = org.jdom.Element("configuration")
            (updated as RunConfiguration).writeExternal(state)
            configuration.readExternal(state)
            project.messageBus.syncPublisher(com.intellij.execution.RunManagerListener.TOPIC).runConfigurationChanged(settings)
            return true
        }

        /** The first patcher that handles [profile], with the variables it read. */
        fun find(profile: RunProfile): Pair<EnvPatcher, Map<String, String>>? {
            for (patcher in EP_NAME.extensionList) {
                val envs = runCatching { patcher.read(profile) }.getOrNull() ?: continue
                return patcher to envs
            }
            return null
        }
    }
}

/**
 * Run configurations with the platform's standard environment variables: Application, JUnit, TestNG, Spring Boot, Kotlin,
 * shell scripts and many more implement [CommonProgramRunConfigurationParameters].
 */
class CommonParametersEnvPatcher : EnvPatcher {
    override fun read(profile: RunProfile): Map<String, String>? =
        if (profile is RunConfiguration && profile is CommonProgramRunConfigurationParameters) profile.envs else null

    override fun copyWith(profile: RunProfile, envs: Map<String, String>): RunProfile {
        val copy = (profile as RunConfiguration).clone()
        (copy as CommonProgramRunConfigurationParameters).envs = LinkedHashMap(envs)
        return copy
    }
}

/** Gradle and other external-system run configurations (`ExternalSystemTaskExecutionSettings.env`). */
class ExternalSystemEnvPatcher : EnvPatcher {
    override fun read(profile: RunProfile): Map<String, String>? = (profile as? ExternalSystemRunConfiguration)?.settings?.env

    override fun copyWith(profile: RunProfile, envs: Map<String, String>): RunProfile {
        val original = profile as ExternalSystemRunConfiguration
        val copy = original.clone()
        // Never write through to the original (tests check that clone() gives the copy settings of its own)
        check(copy.settings !== original.settings) { "External system settings are shared between clones" }
        copy.settings.env = LinkedHashMap(envs)
        return copy
    }
}
