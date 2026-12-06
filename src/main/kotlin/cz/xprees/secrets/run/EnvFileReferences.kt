package cz.xprees.secrets.run

import com.intellij.execution.EnvFilesOptions
import com.intellij.execution.configurations.RunConfiguration
import com.intellij.execution.configurations.RunProfile
import cz.xprees.secrets.SecretsBundle
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.project.Project
import cz.xprees.secrets.core.envspec.EnvFileNames
import cz.xprees.secrets.core.envspec.EnvSpecDecorator
import cz.xprees.secrets.core.envspec.EnvSpecFile
import cz.xprees.secrets.core.envspec.EnvSpecLayers
import cz.xprees.secrets.core.envspec.EnvSpecParser
import cz.xprees.secrets.core.envspec.EnvSpecValue
import cz.xprees.secrets.core.provider.SecretProvider
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.core.resolve.DotEnvTemplates
import cz.xprees.secrets.core.resolve.KeysIndex
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretBindingService
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.ProjectSecretsSettings
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.core.varlock.DEFAULT_INSTANCE
import cz.xprees.secrets.core.varlock.VarlockCompiler
import cz.xprees.secrets.core.varlock.VarlockEvaluator
import cz.xprees.secrets.core.varlock.VarlockException
import cz.xprees.secrets.core.varlock.VarlockExpr
import cz.xprees.secrets.core.varlock.VarlockProblem
import cz.xprees.secrets.core.varlock.VarlockProblem.Code
import cz.xprees.secrets.core.varlock.VarlockProvider
import cz.xprees.secrets.core.varlock.VarlockSecrets
import cz.xprees.secrets.core.varlock.VarlockValue
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap

/**
 * `.env` files may hold references instead of secrets, e.g. a committed `.env` with `DB_PASSWORD=infisical://DB_PASSWORD`.
 *
 * - **Attached files** (a configuration's *Environment file(s)* option, or the *Environment file* field of Node.js and npm):
 *   when one holds references, the plugin reads the files itself, resolves the references, puts all their variables into the
 *   copy of the configuration and detaches the files from the copy, so the IDE doesn't load the unresolved values again.
 * - **The program's own `.env`** (Node.js tools such as Nuxt, Vite and Next.js read `.env` files from their directory by
 *   themselves, see [EnvPatcher.dotenvDirectory]): the files its tool loads ([dotenvTool]: Vite's `.env.[mode]` files, Next.js
 *   by its command, Nuxt's `--dotenv`, CRA, dotenv-flow), else `.env` and `.env.local`. Only their references are resolved and
 *   passed as process variables, which those tools keep over the file. Their other lines stay the program's business.
 * - **Layered files** (setting *Layered .env files*, off by default): `.env.schema` < `.env` < `.env.local` < `.env.[env]` <
 *   `.env.[env].local`, `[env]` being the launch's environment ([layerEnvironment]) and its other names ([EnvFileNames]: built-in
 *   aliases such as `dev`/`development` or the project's table; [layerNames] gives the order). They replace the program's own
 *   pair, and an attached file named `.env` brings its layered siblings along. EnvBridge then reads them itself and passes
 *   **all** their variables (an attached file is detached from the copy). `.env.schema` contributes only static values
 *   (defaults); its undefined items (`KEY=`) and function calls are not passed on.
 * - **Environment from the file name**: a reference without an environment read from `.env.<x>` / `.env.<x>.local`, where `<x>`
 *   names an environment of the bound project ([EnvFileNames.environmentFor], e.g. `.env.production` -> `prod`), reads that
 *   environment ([Prepared.variableEnvironments]), like an explicit `?env=`. Files without an environment part keep following
 *   the launch's environment.
 * - **env-spec decorators** (setting on by default, see [EnvSpecLayers]): the decorators of all these files (and of a
 *   `.env.schema` next to them, layered or not) are merged into [Prepared.spec] for the launch checks.
 * - **varlock compatibility mode** (setting `varlockCompatibility`, off by default): the files are always layered, the
 *   environment may come from `@currentEnv`, `@import(…)` adds files of the project, and item values are read as varlock
 *   values: function values and `${…}` interpolation go to [Prepared.varlock] and are resolved by [VarlockLaunch]; plain values
 *   are passed as they are. See [prepareVarlock].
 *
 * - **Templates** (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, … see [DotEnvTemplates]) are never read for
 *   values: they aren't among the program's files or the layers. The required keys of the templates next to the run's `.env`
 *   files go to [Prepared.templateRequired], for the missing-keys warning ([LaunchChecks]). A template attached explicitly to a
 *   configuration is the configuration's choice and is read like any attached file.
 *
 * Values set on the configuration win over values from files.
 */
object EnvFileReferences {
    private const val MAX_BYTES = 256 * 1024L

    /** The files Node.js tools read from their directory, in the order they apply (later ones win). */
    val DOTENV_NAMES = listOf(".env", ".env.local")

    /** The lowest layer: defaults and decorators (varlock's schema file). */
    const val SCHEMA_NAME = ".env.schema"

    private val SAFE_ENVIRONMENT = Regex("""[A-Za-z0-9_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*""")

    /**
     * The layered file names, lowest precedence first; without an environment only the first three. All file suffixes of the
     * environment count ([EnvFileNames.suffixesFor]: its own name, then its aliases or the project's table row): every shared
     * file below every `.local` one, and within each group the preferred suffix (the environment's own name) last, so it wins.
     * For `dev`: `.env.schema` < `.env` < `.env.local` < `.env.development` < `.env.dev` < `.env.development.local` < `.env.dev.local`.
     * An environment named like a template word (`example`, `sample`, `template`, `dist`) adds no files ([EnvFileNames.isValidSuffix]):
     * `.env.example` and the like are never read at launch.
     */
    fun layerNames(environment: String?, names: EnvFileNames = EnvFileNames.DEFAULT): List<String> {
        val suffixes = environment?.takeIf { SAFE_ENVIRONMENT.matches(it) }?.let(names::suffixesFor).orEmpty().reversed()
        return listOf(SCHEMA_NAME, ".env", ".env.local") + suffixes.map { ".env.$it" } + suffixes.map { ".env.$it.local" }
    }

    /** The project's mapping of environments to file names (the built-in aliases without a project). */
    fun fileNames(profile: RunProfile): EnvFileNames =
        (profile as? RunConfiguration)?.project?.let { runCatching { ProjectSecretsSettings.getInstance(it).envFileNames() }.getOrNull() }
            ?: EnvFileNames.DEFAULT

    /**
     * The environments of the bound project, for mapping file names to environments: the editor's keys index when loaded, else
     * (off the EDT only) the project listing through the secrets cache. Empty when unknown.
     */
    fun knownEnvironments(project: Project): List<String> {
        KeysIndex.getInstance(project).current()?.let { return it.environmentNames }
        if (ApplicationManager.getApplication().isDispatchThread) return emptyList()
        val bindings = SecretBindingService.getInstance(project)
        val binding = runCatching { bindings.boundProvider()?.let(bindings::bindingOrNull) }.getOrNull() ?: return emptyList()
        val projectId = binding.projectId ?: return emptyList()
        return runCatching { SecretsService.getInstance().projects(binding.connection).firstOrNull { it.id == projectId }?.environments?.map { it.slug } }
            .getOrNull().orEmpty()
    }

    /**
     * The environments env files stand for by their names ([EnvFileNames.environmentFor]); the bound project's environments are
     * looked up once, and only for a file whose name has an environment part.
     */
    private class FileEnvironments(private val profile: RunProfile) {
        private val names = fileNames(profile)
        private val known: List<String> by lazy { (profile as? RunConfiguration)?.project?.let(::knownEnvironments).orEmpty() }
        private val cache = HashMap<Path, String?>()

        fun of(file: Path?): String? {
            val name = file?.fileName?.toString() ?: return null
            if (EnvFileNames.suffixOf(name) == null) return null
            return cache.getOrPut(file) { names.environmentFor(name, known) }
        }
    }

    private data class Cached(val modified: Long, val size: Long, val variables: Map<String, String>, val spec: EnvSpecFile, val text: String)

    private val cache = ConcurrentHashMap<Path, Cached>()

    private val settings get() = SecretsAppSettings.getInstance().state

    /**
     * The environment whose `.env.[env]` files a launch reads: [override] ("Run with environment…"), `ENVBRIDGE_ENVIRONMENT` on
     * the configuration, else the environment the bound provider's binding selects (status bar, project file, default). Null
     * when none can be worked out or the name isn't a plain file name part.
     */
    fun layerEnvironment(profile: RunProfile, configured: Map<String, String>, override: String? = null): String? {
        val explicit = override?.takeIf { it.isNotBlank() } ?: SecretBindingService.environmentOverride(configured)
        val project = (profile as? RunConfiguration)?.project ?: return explicit
        val bindings = SecretBindingService.getInstance(project)
        val environment = runCatching { bindings.boundProvider()?.let { bindings.binding(it, explicit).environment } }.getOrNull()
            ?: explicit ?: ProjectSecretsSettings.getInstance(project).state.environment
        return environment?.takeIf { SAFE_ENVIRONMENT.matches(it) }
    }

    /**
     * The env files attached to [profile], resolved against the project directory; empty when it has none. With
     * [layeredFor] (the environment of layered files, or "" for layering without one), an attached `.env` brings its layered
     * siblings along.
     */
    fun files(profile: RunProfile, layeredFor: String? = null): List<Path> {
        if (profile !is RunConfiguration) return emptyList()
        val options = (profile as? EnvFilesOptions)?.envFilePaths.orEmpty()
        val own = EnvPatcher.EP_NAME.extensionList.firstOrNull { runCatching { it.read(profile) }.getOrNull() != null }
            ?.let { runCatching { it.attachedEnvFiles(profile) }.getOrNull() }.orEmpty()
        val attached = (options + own).filter { it.isNotBlank() }.mapNotNull { expand(profile, it) }.distinct()
        if (layeredFor == null) return attached
        return attached.flatMap { file ->
            if (file.fileName?.toString() != ".env") return@flatMap listOf(file)
            layerNames(layeredFor.ifEmpty { null }, fileNames(profile)).map { file.resolveSibling(it) }.filter { it == file || Files.isRegularFile(it) }
        }.distinct()
    }

    /**
     * The `.env` files the program of [profile] reads by itself (existing ones that aren't also attached): those its tool loads
     * ([dotenvTool]: Vite's `.env.[mode]`, Next.js, Nuxt's `--dotenv`, …), else [DOTENV_NAMES]; with [layeredFor], the layered
     * files of that directory instead.
     */
    fun dotenvFiles(profile: RunProfile, layeredFor: String? = null): List<Path> {
        val directory = dotenvDirectory(profile) ?: return emptyList()
        val attached = files(profile, layeredFor).toSet()
        val names = if (layeredFor != null) layerNames(layeredFor.ifEmpty { null }, fileNames(profile)) else dotenvTool(profile)?.files ?: DOTENV_NAMES
        return names.map { directory.resolve(it).normalize() }.filter { it !in attached && Files.isRegularFile(it) }
    }

    /**
     * The tool [profile] runs and the `.env` files it loads by itself ([DotenvTools], from the npm script in `package.json` or
     * the Node.js file and its arguments), or null when it isn't recognised.
     */
    fun dotenvTool(profile: RunProfile): DotenvTools.Detected? {
        if (profile !is RunConfiguration) return null
        val (patcher, configured) = EnvPatcher.find(profile) ?: return null
        val command = runCatching { patcher.dotenvCommand(profile) }.getOrNull() ?: return null
        return runCatching { DotenvTools.detect(command, configured) }.getOrNull()
    }

    /** The directory whose `.env` files the program of [profile] reads by itself ([EnvPatcher.dotenvDirectory]), or null. */
    fun dotenvDirectory(profile: RunProfile): Path? {
        if (profile !is RunConfiguration) return null
        val (patcher, _) = EnvPatcher.find(profile) ?: return null
        return runCatching { patcher.dotenvDirectory(profile) }.getOrNull()?.let { expand(profile, it) }
    }

    /** Variables of the files, in order (later files win), read with a small modification-time cache. */
    fun variables(files: List<Path>): LinkedHashMap<String, String> {
        val result = LinkedHashMap<String, String>()
        for (file in files) result.putAll(read(file)?.variables.orEmpty())
        return result
    }

    /** Per variable of [files], the file its value comes from (the last one that defines it). */
    private fun origins(files: List<Path>): Map<String, Path> {
        val result = HashMap<String, Path>()
        for (file in files) read(file)?.variables?.keys?.forEach { result[it] = file }
        return result
    }

    /** Whether any env file of [profile] (attached or read by the program) contains a secret reference. Cheap enough for `canRun`. */
    fun hasReferences(profile: RunProfile, resolver: LaunchSecretResolver): Boolean {
        val layered = layeredFor(profile, EnvPatcher.find(profile)?.second.orEmpty(), null)
        val files = files(profile, layered) + dotenvFiles(profile, layered)
        return files.isNotEmpty() && resolver.hasReferences(variables(files))
    }

    /**
     * Whether the env files of [profile] use env-spec decorators EnvBridge acts on (and the setting is on): such launches go
     * through EnvBridge for the checks even without references. Cheap enough for `canRun` (parsed files are cached).
     */
    fun usesDecorators(profile: RunProfile): Boolean {
        if (!settings.envSpecDecorators) return false
        val layered = layeredFor(profile, EnvPatcher.find(profile)?.second.orEmpty(), null)
        return specFiles(profile, layered).any { file -> read(file)?.spec?.let(EnvSpecLayers::usesNative) == true }
    }

    /**
     * What a launch of [profile] starts from.
     *
     * @property envs [configured], under the references of the program's own `.env` files (all their variables when layered)
     *   and, when the attached files are used, all variables of the attached files
     * @property detach whether the attached files are used (and must be detached from the copy): they hold references,
     *   declare `@internal` keys, or layering added files to them
     * @property spec the merged decorators ([EnvSpecLayers.NONE] when off or unused)
     * @property fileValues every variable of every file read (references unresolved), for the checks
     * @property environment the environment used for the layered files and `forEnv(…)`, if any
     * @property varlock the varlock values to resolve after the references (varlock compatibility mode), or null
     * @property variableEnvironments variable -> the environment its reference reads because of the name of the file it came
     *   from (`.env.production` -> `prod`), for [LaunchSecretResolver.resolve]; a reference naming an environment keeps its own
     */
    class Prepared(
        val envs: Map<String, String>,
        val detach: Boolean,
        val spec: EnvSpecLayers,
        val fileValues: Map<String, String>,
        val environment: String?,
        val varlock: VarlockPlan? = null,
        /** Required keys of the templates next to the run's `.env` files ([templateKeys]): key -> the template's file name. */
        val templateRequired: Map<String, String> = emptyMap(),
        val variableEnvironments: Map<String, String> = emptyMap(),
    ) {
        /**
         * Checks the launch's final environment: the files' values overlaid with [resolved] (resolved references and values set
         * on the configuration).
         */
        fun check(resolved: Map<String, String>): EnvSpecLayers.Check {
            if (!spec.active) return EnvSpecLayers.NONE.check(emptyMap())
            val check = spec.check(LinkedHashMap(fileValues).apply { putAll(resolved) })
            // varlock's @init… credentials (clientSecret=$INFISICAL_CLIENT_SECRET) aren't needed: EnvBridge signs in by itself
            val credentials = varlock?.credentialKeys.orEmpty()
            return if (credentials.isEmpty()) check else check.copy(missingRequired = check.missingRequired.filter { it !in credentials })
        }

        override fun toString(): String = "Prepared(keys=${envs.keys}, detach=$detach, environment=$environment)"
    }

    /** Reads the env files of a launch of [profile]; [override] is the environment of "Run with environment…". Reads the disk. */
    fun prepare(profile: RunProfile, configured: Map<String, String>, resolver: LaunchSecretResolver, override: String? = null): Prepared {
        if (settings.varlockCompatibility) return prepareVarlock(profile, configured, override)
        val layeredOn = settings.layeredEnvFiles
        val selected = if (layeredOn) layerEnvironment(profile, configured, override) else null
        val layered = if (layeredOn) selected.orEmpty() else null
        val plainAttached = files(profile)
        val attachedFiles = files(profile, layered)
        val dotenvFiles = dotenvFiles(profile, layered)
        val attached = variables(attachedFiles)
        val dotenv = variables(dotenvFiles)
        val specs = if (settings.envSpecDecorators) specFiles(profile, layered).mapNotNull { read(it)?.spec } else emptyList()
        // The environment also answers forEnv(…) in decorators
        val environment = if (layeredOn) selected else if (specs.any(EnvSpecLayers::usesNative)) layerEnvironment(profile, configured, override) else null
        val spec = EnvSpecLayers.of(specs, environment)
        val internal = spec.keys.values.filter { it.internal }.map { it.key }
        val useFiles = resolver.hasReferences(attached) || attachedFiles != plainAttached || internal.any { it in attached }
        val result = LinkedHashMap<String, String>()
        dotenv.forEach { (name, value) -> if (layered != null || resolver.hasReferences(mapOf(name to value))) result[name] = value }
        if (useFiles) result.putAll(attached)
        val fileValues = LinkedHashMap(dotenv).apply { putAll(attached) }
        val templates = templateKeys(profile, attachedFiles)
        if (result.isEmpty()) return Prepared(configured, false, spec, fileValues, environment, templateRequired = templates)
        // References from .env.<environment> files read that environment
        val fileEnvironments = FileEnvironments(profile)
        val attachedOrigins = if (useFiles) origins(attachedFiles) else emptyMap()
        val dotenvOrigins = origins(dotenvFiles)
        val variableEnvironments = LinkedHashMap<String, String>()
        for ((name, value) in result) {
            if (name in configured || !resolver.hasReferences(mapOf(name to value))) continue
            fileEnvironments.of(attachedOrigins[name] ?: dotenvOrigins[name])?.let { variableEnvironments[name] = it }
        }
        result.putAll(configured)
        return Prepared(result, useFiles, spec, fileValues, environment, templateRequired = templates, variableEnvironments = variableEnvironments)
    }

    /**
     * The variables a launch of [profile] starts from and whether the attached files are used (see [prepare]).
     */
    fun effective(profile: RunProfile, configured: Map<String, String>, resolver: LaunchSecretResolver): Pair<Map<String, String>, Boolean> =
        prepare(profile, configured, resolver).let { it.envs to it.detach }

    /** A copy of [copy] without attached env files (only for copies made by an [EnvPatcher]). */
    fun detach(copy: RunProfile) {
        if (copy is EnvFilesOptions) copy.envFilePaths = emptyList()
        EnvPatcher.find(copy)?.first?.let { runCatching { it.detachEnvFiles(copy) } }
    }

    /** The environment for layered files ("" without one), or null when layering is off (the varlock mode always layers). */
    private fun layeredFor(profile: RunProfile, configured: Map<String, String>, override: String?): String? =
        if (settings.layeredEnvFiles || settings.varlockCompatibility) layerEnvironment(profile, configured, override).orEmpty() else null

    /**
     * Whether the env files of [profile] use varlock values (varlock mode on): a function value, `${…}` interpolation, or
     * `@import` / `@currentEnv` / `@init…` in a header. Such launches go through EnvBridge. Cheap enough for `canRun`.
     */
    fun usesVarlock(profile: RunProfile): Boolean {
        if (!settings.varlockCompatibility) return false
        val layered = layeredFor(profile, EnvPatcher.find(profile)?.second.orEmpty(), null)
        return specFiles(profile, layered).any { file -> read(file)?.spec?.let(::hasVarlockValues) == true }
    }

    private fun hasVarlockValues(spec: EnvSpecFile): Boolean =
        spec.rootDecorators.any { it.name == "import" || it.name == "currentEnv" || VarlockProvider.ofInit(it.name) != null } ||
            spec.items.any { item ->
                when (val value = item.value) {
                    is EnvSpecValue.Call, is EnvSpecValue.Ref -> true
                    is EnvSpecValue.Literal -> value.quote != "'" && '$' in value.value
                    else -> false
                }
            }

    /** One env file of a varlock launch: its parsed form, with `pick=` / `omit=` of the `@import` that brought it applied. */
    private class Layer(val path: Path, val spec: EnvSpecFile)

    /**
     * The varlock mode's reading of a launch's env files:
     *
     * 1. the environment: *Run with environment…*, else the value of the item `@currentEnv` names (`@currentEnv=$APP_ENV`: the
     *    run configuration's `APP_ENV`, else its value in `.env.schema` / `.env` / `.env.local`), else EnvBridge's
     *    ([layerEnvironment]: `ENVBRIDGE_ENVIRONMENT`, the binding's environment);
     * 2. the layered files of that environment (`.env.schema` < `.env` < `.env.local` < `.env.[env]` < `.env.[env].local`, attached
     *    files above them), each preceded by the files its `@import(./path, pick=, omit=, allowMissing=, enabled=)` brings in
     *    (only files inside the project; others are refused);
     * 3. per key the definition of the file with the highest precedence (`KEY=` defines nothing, as in varlock): plain values
     *    go to [Prepared.envs] (EnvBridge references among them resolve as usual), varlock expressions to [Prepared.varlock].
     *
     * Decorators are merged with varlock's defaults for unmarked files ([EnvSpecLayers.Defaults.VARLOCK]).
     */
    private fun prepareVarlock(profile: RunProfile, configured: Map<String, String>, override: String?): Prepared {
        val problems = mutableListOf<VarlockLocatedProblem>()
        val projectDir = (profile as? RunConfiguration)?.project?.basePath?.let { runCatching { Path.of(it).toRealPath() }.getOrNull() }
        val baseLayers = layers(specFiles(profile, ""), null, projectDir, mutableListOf())
        val fromFile = currentEnvironment(baseLayers, configured, problems)
        val environment = (override?.takeIf { it.isNotBlank() } ?: fromFile ?: layerEnvironment(profile, configured, null))
            ?.takeIf { SAFE_ENVIRONMENT.matches(it) }
        val layers = layers(specFiles(profile, environment.orEmpty()), environment, projectDir, problems)

        val inits = layers.flatMap { layer -> layer.spec.rootDecorators.mapNotNull { d -> VarlockProvider.ofInit(d.name)?.let { Triple(it, d, layer) } } }
        val compiler = VarlockCompiler(
            inits.groupBy({ it.first }, { VarlockSecrets.staticArg(it.second, "id") ?: DEFAULT_INSTANCE }).mapValues { it.value.toSet() - DEFAULT_INSTANCE },
        )
        val instances = LinkedHashMap<Pair<VarlockProvider, String>, Map<String, VarlockExpr>>()
        val credentialKeys = LinkedHashSet<String>()
        val warnings = mutableListOf<String>()
        for ((provider, decorator, layer) in inits) {
            val id = VarlockSecrets.staticArg(decorator, "id") ?: DEFAULT_INSTANCE
            val args = LinkedHashMap<String, VarlockExpr>()
            for (arg in decorator.args.orEmpty()) {
                val name = arg.key ?: continue
                when (name) {
                    in provider.connectionArgs -> {
                        val compiled = compiler.compile(arg.value, null)
                        compiled.expr?.let { args[name] = it }
                        compiled.problems.forEach { problems += VarlockLocatedProblem(it, location(layer, decorator)) }
                    }
                    // Never read: EnvBridge signs in with its own stored credentials
                    in provider.credentialArgs -> {
                        credentialKeys += references(arg.value)
                        val inline = arg.value as? EnvSpecValue.Literal
                        if (name in VarlockProvider.SECRET_CREDENTIALS && inline != null && inline.value.isNotEmpty() && '$' !in inline.value) {
                            warnings += SecretsBundle.message("varlock.warning.inline.credential", decorator.name, name, layer.path.fileName.toString())
                        }
                    }
                }
            }
            instances[provider to id] = args
        }
        for (layer in layers) {
            layer.spec.rootDecorator("setValuesBulk")?.let { bulk ->
                // enabled=false: varlock loads nothing either
                if ((bulk.args?.lastOrNull { it.key == "enabled" }?.value as? EnvSpecValue.Literal)?.let { it.quote == null && it.value == "false" } == true) return@let
                val function = ((bulk.args?.firstOrNull { it.key == null }?.value ?: bulk.value) as? EnvSpecValue.Call)?.name ?: "setValuesBulk"
                problems += VarlockLocatedProblem(VarlockProblem(Code.BULK, null, listOf("$function()")), location(layer, bulk))
            }
        }

        val schemes = SecretProvider.all().map { it.referenceScheme }
        val fileEnvironments = FileEnvironments(profile)
        val variableEnvironments = LinkedHashMap<String, String>()
        val envs = LinkedHashMap<String, String>()
        val fileValues = LinkedHashMap<String, String>()
        val definitions = LinkedHashMap<String, VarlockExpr>()
        val locations = LinkedHashMap<String, VarlockLocation>()
        for ((key, definition) in definitions(layers, compiler, schemes)) {
            if (key in configured) continue
            locations[key] = definition.location
            definition.problems.forEach { problems += VarlockLocatedProblem(it, definition.location) }
            when (val expr = definition.expr) {
                null, VarlockExpr.Undefined -> Unit
                is VarlockExpr.Text -> {
                    envs[key] = expr.value
                    fileValues[key] = expr.value
                    // An EnvBridge reference in .env.<environment> reads that environment (varlock functions keep varlock's)
                    if (schemes.any { SecretReference.looksLikeReference(expr.value, it) }) {
                        fileEnvironments.of(definition.location.file)?.let { variableEnvironments[key] = it }
                    }
                }
                else -> definitions[key] = expr
            }
        }
        envs.putAll(configured)
        // A credential item another value uses is needed after all
        credentialKeys.removeAll(definitions.values.flatMap(::referencedNames).toSet())
        val plan = VarlockPlan(definitions, instances, problems.distinct(), locations, credentialKeys, warnings, environment)
        val specs = if (settings.envSpecDecorators) layers.map { it.spec } else emptyList()
        val spec = EnvSpecLayers.of(specs, environment, EnvSpecLayers.Defaults.VARLOCK, always = settings.envSpecDecorators)
        val attachedFiles = files(profile, environment.orEmpty())
        return Prepared(envs, attachedFiles.isNotEmpty(), spec, fileValues, environment, plan, templateKeys(profile, attachedFiles), variableEnvironments)
    }

    /**
     * The required keys ([DotEnvTemplates.keys]) of the templates ([DotEnvTemplates.NAMES]) in the directories of the run's `.env`
     * files: the directory whose files the program reads by itself and those of [attached]. Key -> the template's file name.
     */
    fun templateKeys(profile: RunProfile, attached: List<Path>): Map<String, String> {
        val directories = (listOfNotNull(dotenvDirectory(profile)) + attached.mapNotNull { it.parent }).map { it.normalize() }.distinct()
        val result = LinkedHashMap<String, String>()
        for (directory in directories) {
            for (name in DotEnvTemplates.NAMES) {
                val file = directory.resolve(name)
                if (!Files.isRegularFile(file)) continue
                val text = read(file)?.text ?: continue
                runCatching { DotEnvTemplates.requiredKeys(text) }.getOrDefault(emptyList()).forEach { result.putIfAbsent(it, name) }
            }
        }
        return result
    }

    private class Definition(val expr: VarlockExpr?, val problems: List<VarlockProblem>, val location: VarlockLocation)

    /** Per key, the definition of the layer with the highest precedence (`KEY=` defines nothing). */
    private fun definitions(layers: List<Layer>, compiler: VarlockCompiler, schemes: List<String>): Map<String, Definition> {
        val result = LinkedHashMap<String, Definition>()
        for (layer in layers) {
            for (item in layer.spec.items) {
                // An EnvBridge binding comment (`KEY= # infisical://KEY`) stands for its reference, as without the varlock mode
                val binding = item.trailingComment?.let { DotEnv.bindingOf(it, schemes) }
                if (binding == null && item.value == null) continue
                val compiled = if (binding != null) VarlockCompiler.Result(VarlockExpr.Text(binding), emptyList()) else compiler.compile(item.value, item.key)
                result[item.key] = Definition(compiled.expr, compiled.problems, VarlockLocation(layer.path, item.line))
            }
        }
        return result
    }

    /** The value of the item `@currentEnv` names, from the configuration or the base files; null when it has none. */
    private fun currentEnvironment(layers: List<Layer>, configured: Map<String, String>, problems: MutableList<VarlockLocatedProblem>): String? {
        val (layer, decorator) = layers.flatMap { layer -> listOfNotNull(layer.spec.rootDecorator("currentEnv")?.let { layer to it }) }.lastOrNull() ?: return null
        val compiler = VarlockCompiler()
        val expr = compiler.compile(decorator.value, null).expr ?: return null
        // The configuration's value wins over the files' (it is the process environment varlock reads first)
        val definitions = definitions(layers, compiler, emptyList()).filterKeys { it !in configured }.mapNotNull { (key, d) -> d.expr?.let { key to it } }.toMap()
        val evaluator = VarlockEvaluator(definitions, { name -> (configured[name] ?: System.getenv(name))?.let { VarlockValue(it) } }, null) { _, _, _ ->
            throw VarlockException(VarlockProblem(Code.SECRET_IN_DECORATOR, null, listOf("@currentEnv")))
        }
        return try {
            evaluator.evaluate(expr, null).text?.takeIf { it.isNotBlank() }
        } catch (e: VarlockException) {
            problems += VarlockLocatedProblem(e.problem, location(layer, decorator))
            null
        }
    }

    /** [files] in order, each preceded by what its `@import(…)`s bring in (recursively, each file once). */
    private fun layers(files: List<Path>, environment: String?, projectDir: Path?, problems: MutableList<VarlockLocatedProblem>): List<Layer> {
        val result = mutableListOf<Layer>()
        val seen = HashSet<Path>()
        fun add(file: Path, filter: (String) -> Boolean, depth: Int) {
            val real = runCatching { file.toRealPath() }.getOrDefault(file.normalize())
            if (!seen.add(real) || depth > MAX_IMPORT_DEPTH) return
            val spec = read(file)?.spec ?: return
            for (decorator in spec.rootDecorators.filter { it.name == "import" }) {
                val args = decorator.args ?: continue
                fun named(name: String) = args.lastOrNull { it.key == name }?.value
                val enabled = when (val value = named("enabled")) {
                    null -> true
                    is EnvSpecValue.Literal -> value.value != "false"
                    is EnvSpecValue.Call -> value.name == "forEnv" && environment != null &&
                        value.positional.any { (it as? EnvSpecValue.Literal)?.value == environment }
                    else -> true
                }
                if (!enabled) continue
                val pathText = (args.firstOrNull { it.key == null }?.value as? EnvSpecValue.Literal)?.value ?: continue
                // Inside the project only, symbolic links followed (an absolute path or ../ out of it is refused)
                val target = real.resolveSibling(pathText).normalize()
                val targetReal = runCatching { target.toRealPath() }.getOrNull()
                if (projectDir == null || !(targetReal ?: target).startsWith(projectDir)) {
                    problems += VarlockLocatedProblem(VarlockProblem(Code.IMPORT_OUTSIDE, null, listOf(pathText)), VarlockLocation(file, lineOf(file, decorator)))
                    continue
                }
                if (targetReal == null || !Files.isRegularFile(targetReal)) {
                    val allowMissing = (named("allowMissing") as? EnvSpecValue.Literal)?.value == "true"
                    if (targetReal != null || !allowMissing) {
                        problems += VarlockLocatedProblem(VarlockProblem(Code.IMPORT_MISSING, null, listOf(pathText)), VarlockLocation(file, lineOf(file, decorator)))
                    }
                    continue
                }
                val pick = names(named("pick"))
                val omit = names(named("omit")).orEmpty()
                add(targetReal, { key -> filter(key) && (pick == null || key in pick) && key !in omit }, depth + 1)
            }
            result += Layer(file, spec.copy(items = spec.items.filter { filter(it.key) }))
        }
        files.forEach { add(it, { true }, 0) }
        return result
    }

    private const val MAX_IMPORT_DEPTH = 10

    /** `pick=[A, B]` or `pick=A` -> the names; null when not given. */
    private fun names(value: EnvSpecValue?): Set<String>? = when (value) {
        null -> null
        is EnvSpecValue.Array -> value.items.mapNotNull { (it as? EnvSpecValue.Literal)?.value }.toSet()
        is EnvSpecValue.Literal -> setOf(value.value)
        else -> emptySet()
    }

    /** The names a value refers to (`$A`, `ref(A)`, `concat($A, …)`). */
    private fun references(value: EnvSpecValue): Set<String> = when (value) {
        is EnvSpecValue.Ref -> setOf(value.name)
        is EnvSpecValue.Call -> if (value.name == "ref") value.positional.mapNotNull { (it as? EnvSpecValue.Literal)?.value }.toSet() else value.args.flatMap { references(it.value) }.toSet()
        is EnvSpecValue.Literal -> if (value.quote == "'") emptySet() else Regex("""\$\{?([A-Za-z_][A-Za-z0-9_]*)""").findAll(value.value).map { it.groupValues[1] }.toSet()
        is EnvSpecValue.Array -> value.items.flatMap(::references).toSet()
    }

    /** The items a compiled value refers to. */
    private fun referencedNames(expr: VarlockExpr): List<String> = when (expr) {
        is VarlockExpr.Ref -> listOf(expr.name)
        is VarlockExpr.Pure -> expr.args.flatMap(::referencedNames)
        is VarlockExpr.Secret -> (expr.call.positional + expr.call.named.values).flatMap(::referencedNames)
        is VarlockExpr.Text, VarlockExpr.Undefined -> emptyList()
    }

    private fun location(layer: Layer, decorator: EnvSpecDecorator) = VarlockLocation(layer.path, lineOf(layer.path, decorator))

    /** The zero-based line of [decorator] in [file]. */
    private fun lineOf(file: Path, decorator: EnvSpecDecorator): Int {
        val text = read(file)?.text ?: return 0
        return text.subSequence(0, decorator.range.first.coerceIn(0, text.length)).count { it == '\n' }
    }

    /** The files whose decorators count, lowest precedence first: schemas next to them, the program's files, attached files. */
    private fun specFiles(profile: RunProfile, layered: String?): List<Path> {
        val files = dotenvFiles(profile, layered) + files(profile, layered)
        val directories = (listOfNotNull(dotenvDirectory(profile)) + files.mapNotNull { it.parent }).distinct()
        val schemas = directories.map { it.resolve(SCHEMA_NAME).normalize() }.filter { it !in files && Files.isRegularFile(it) }
        return (schemas + files).distinct()
    }

    private fun expand(profile: RunConfiguration, raw: String): Path? {
        val base = profile.project.basePath
        val expanded = raw.trim()
            .replace("\$PROJECT_DIR\$", base.orEmpty())
            .replace("\$USER_HOME\$", System.getProperty("user.home"))
            .let { if (it.startsWith("~/")) System.getProperty("user.home") + it.substring(1) else it }
        return runCatching { Path.of(expanded).let { p -> if (p.isAbsolute || base == null) p else Path.of(base).resolve(p) }.normalize() }.getOrNull()
    }

    private fun read(file: Path): Cached? {
        val modified = runCatching { Files.getLastModifiedTime(file).toMillis() }.getOrNull() ?: return null
        val size = runCatching { Files.size(file) }.getOrDefault(0L)
        if (size > MAX_BYTES) return null
        cache[file]?.takeIf { it.modified == modified && it.size == size }?.let { return it }
        val text = runCatching { Files.readString(file) }.getOrNull() ?: return null
        val spec = runCatching { EnvSpecParser.parse(text) }.getOrDefault(EnvSpecFile.EMPTY)
        val variables = if (file.fileName?.toString() == SCHEMA_NAME) {
            schemaDefaults(spec)
        } else {
            runCatching { DotEnv.parse(text, SecretProvider.all().map { it.referenceScheme }) }.getOrDefault(LinkedHashMap())
        }
        return Cached(modified, size, variables, spec, text).also { cache[file] = it }
    }

    /** The static values of a schema: undefined items (`KEY=`), references and function calls are left out. */
    private fun schemaDefaults(spec: EnvSpecFile): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        for (item in spec.items) {
            val literal = item.value as? EnvSpecValue.Literal
            if (literal != null) result[item.key] = literal.value else result.remove(item.key)
        }
        return result
    }
}
