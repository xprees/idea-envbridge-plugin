package cz.xprees.secrets.run

import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.envspec.BoundedRegex
import cz.xprees.secrets.core.resolve.EnvResolution

/**
 * Applies the env-spec decorators of a launch's env files ([EnvFileReferences.Prepared.spec]) to its resolved environment,
 * before [SecretsProgramRunner] hands it to the process:
 *
 * - `@required` keys whose value is missing or empty stop the launch ([Outcome.missingRequired]);
 * - values of `@sensitive` keys are masked in the console like secrets from a secret manager ([Outcome.maskedValues]);
 * - `@internal` keys are left out of the process environment (a value set on the configuration itself is kept);
 * - values that don't fit their `@type` become warnings naming the key and the type, never the value; the launch goes on. So
 *   do values that couldn't be checked because the file's `matches=` pattern took too long ([BoundedRegex]);
 * - required keys of the `.env` templates next to the run's `.env` files ([EnvFileReferences.Prepared.templateRequired]) that
 *   nothing provides (no secret, `.env` file, value on the configuration, local override or variable of the IDE's own environment,
 *   which the process inherits) become a warning ([Outcome.templateMissing]); the launch goes on.
 */
object LaunchChecks {

    /** What the launch does. [environment] and [maskedValues] hold values: never log them (`toString` leaves them out). */
    class Outcome(
        val environment: Map<String, String>,
        val maskedValues: Set<String>,
        val missingRequired: List<String>,
        /** Values that don't fit their `@type`, or couldn't be checked against it: key and type, never the value. */
        val typeWarnings: List<String>,
        /** Required keys of a template ([EnvFileReferences.Prepared.templateRequired]) nothing provides: key -> template name. */
        val templateMissing: Map<String, String> = emptyMap(),
    ) {
        override fun toString(): String =
            "Outcome(keys=${environment.keys}, masked=${maskedValues.size}, missingRequired=$missingRequired, typeWarnings=$typeWarnings, " +
                "templateMissing=${templateMissing.keys})"

        /** One line per template naming its missing keys (names only), for the notification and the console summary. */
        fun templateWarnings(): List<String> =
            templateMissing.entries.groupBy({ it.value }, { it.key }).map { (template, keys) ->
                SecretsBundle.message("template.launch.missing", template, keys.size, keys.joinToString(", "))
            }
    }

    /**
     * Off the EDT: a `matches=` pattern runs here (bounded, but up to [BoundedRegex.DEFAULT_TIMEOUT_MS] per value).
     *
     * @param parent the environment the launched process inherits (the IDE's own); a key set there counts as provided
     */
    fun apply(
        files: EnvFileReferences.Prepared,
        resolved: EnvResolution.Result,
        configured: Map<String, String>,
        parent: Map<String, String> = System.getenv(),
    ): Outcome {
        val check = files.check(resolved.environment)
        val warnings = check.typeMismatches.map { (key, expected) -> SecretsBundle.message("envspec.launch.type", key, expected) } +
            check.typeUnchecked.map { (key, expected) -> SecretsBundle.message("envspec.launch.type.unchecked", key, expected) }
        val environment = resolved.environment.filterKeys { it !in check.internalKeys || it in configured }
        // Local overrides are already in the resolved environment (they replace secrets); @required keys are reported on their own
        val credentials = files.varlock?.credentialKeys.orEmpty()
        val templateMissing = files.templateRequired.filterKeys { key ->
            key !in check.missingRequired && key !in credentials &&
                listOf(resolved.environment, files.fileValues, configured, parent).none { !it[key].isNullOrEmpty() }
        }
        return Outcome(environment, resolved.secretValues + check.sensitiveValues, check.missingRequired, warnings, templateMissing)
    }
}
