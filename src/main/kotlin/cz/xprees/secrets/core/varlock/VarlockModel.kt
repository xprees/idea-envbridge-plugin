package cz.xprees.secrets.core.varlock

import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.reference.SecretReference

/**
 * The varlock plugins whose secret functions EnvBridge resolves itself, through its own connections. Verified against the
 * published packages (README and `dist/plugin.cjs`): varlock 1.25.0 with `@varlock/1password-plugin` 2.0.7,
 * `@varlock/infisical-plugin` 2.1.3, `@varlock/hashicorp-vault-plugin` 2.1.2, `@varlock/doppler-plugin` 2.0.2 and
 * `@varlock/aws-secrets-plugin` 1.3.0 and `@varlock/bitwarden-plugin` 2.0.3. Nothing of the plugins is loaded or run.
 *
 * @property scheme the EnvBridge reference scheme the function maps to
 * @property initDecorator the root decorator that declares an instance (`@initInfisical(…)`)
 * @property functions the item functions of the plugin EnvBridge resolves
 * @property maxArgs the most positional arguments a function takes, the instance ID included: varlock reads the first of that
 *   many as the instance (`vaultSecret(id, ref)`, `infisical(id, name, path)`)
 * @property connectionArgs arguments of [initDecorator] EnvBridge reads to map the instance to a connection or a reference;
 *   every other argument is ignored (credentials above all, see [credentialArgs])
 * @property credentialArgs arguments that carry credentials or sign-in settings: never read; secrets written inline cause a
 *   warning ([SECRET_CREDENTIALS])
 * @property ignoredArgs the plugin's other arguments, which don't matter to EnvBridge (`cacheTtl`: EnvBridge fetches fresh
 *   values for every launch)
 * @property namedArgs the named arguments the functions read; varlock ignores others, and so does EnvBridge
 * @property allowMissing whether the plugin has `allowMissing` (on the function, and on [initDecorator] as the default)
 */
enum class VarlockProvider(
    val scheme: String,
    val initDecorator: String,
    val functions: Set<String>,
    val maxArgs: Int,
    val connectionArgs: Set<String>,
    val credentialArgs: Set<String>,
    val ignoredArgs: Set<String>,
    val namedArgs: Set<String>,
    val allowMissing: Boolean,
) {
    INFISICAL(
        "infisical", "initInfisical", setOf("infisical"), 3,
        setOf("projectId", "environment", "secretPath", "siteUrl", "allowMissing"),
        setOf("clientId", "clientSecret", "identityId", "oidcToken"),
        setOf("cacheTtl"), setOf("allowMissing"), allowMissing = true,
    ),
    VAULT(
        "vault", "initHcpVault", setOf("vaultSecret"), 2,
        setOf("url", "namespace", "defaultPath", "pathPrefix"),
        setOf("token", "roleId", "secretId", "jwtRole", "jwtAuthPath", "oidcToken"),
        setOf("cacheTtl"), setOf("key", "raw"), allowMissing = false,
    ),
    ONEPASSWORD(
        "op", "initOp", setOf("op"), 2,
        setOf("account", "connectHost", "allowMissing"),
        setOf("token", "connectToken", "allowAppAuth", "useCliWithServiceAccount"),
        setOf("cacheTtl"), setOf("allowMissing"), allowMissing = true,
    ),
    DOPPLER("doppler", "initDoppler", setOf("doppler"), 2, setOf("project", "config"), setOf("serviceToken"), setOf("cacheTtl"), emptySet(), allowMissing = false),
    AWS(
        "aws-sm", "initAws", setOf("awsSecret"), 2,
        setOf("region", "namePrefix", "profile"),
        setOf("accessKeyId", "secretAccessKey", "sessionToken", "oidcRoleArn", "oidcSessionName", "oidcToken"),
        setOf("cacheTtl"), setOf("key"), allowMissing = false,
    ),

    /**
     * `@varlock/bitwarden-plugin`'s Password Manager half: `bwp("item", field=…)` with `@initBwp(…)`. The plugin reads through
     * `bw get item`, so the item is found by bw's search, not by a path ([VarlockItemSearch]). `@initBwp` names no server (bw
     * keeps its own), so the instance's connection is the binding's or the connection named like a named instance.
     */
    BITWARDEN(
        "bw", "initBwp", setOf("bwp"), 2,
        emptySet(),
        setOf("sessionToken", "masterPassword"),
        setOf("sessionTtl", "cacheTtl", "appDataDir"), setOf("field"), allowMissing = false,
    ),

    /**
     * The same plugin's Secrets Manager half: `bitwarden(secretId)` with `@initBitwarden(accessToken=…, apiUrl=…, identityUrl=…)`.
     * The secret is named by its ID (a UUID), in any project the machine account may read ([VarlockItemSearch]). An instance
     * with `apiUrl=` / `identityUrl=` uses the Secrets Manager connection with those addresses; otherwise the binding's or the
     * one named like the instance.
     */
    BITWARDEN_SM("bws", "initBitwarden", setOf("bitwarden"), 2, setOf("apiUrl", "identityUrl"), setOf("accessToken"), setOf("cacheTtl"), emptySet(), allowMissing = false),
    ;

    /** Every argument of [initDecorator], in the order the editor offers them (`id` first). */
    val initArgs: List<String> get() = listOf("id") + connectionArgs + credentialArgs + ignoredArgs

    companion object {
        /**
         * The plugins' bulk loaders, for `@setValuesBulk(…)` only: `opLoadEnvironment([id,] environmentId)` (a 1Password
         * Environment), `infisicalBulk([id,] path=, tag=)` (a folder of the instance's environment), `dopplerBulk([id])` (the
         * instance's config).
         */
        val BULK_FUNCTIONS = setOf("opLoadEnvironment", "infisicalBulk", "dopplerBulk")

        /** The provider of the item function [name], or null. */
        fun ofFunction(name: String): VarlockProvider? = entries.firstOrNull { name in it.functions }

        /** The provider declared by the root decorator [name], or null. */
        fun ofInit(name: String): VarlockProvider? = entries.firstOrNull { it.initDecorator == name }

        /** Credential arguments that carry a secret itself (warned about when written inline), not just an identifier. */
        val SECRET_CREDENTIALS = setOf("clientSecret", "oidcToken", "token", "secretId", "connectToken", "serviceToken", "secretAccessKey", "sessionToken", "masterPassword", "accessToken")
    }
}

/**
 * A client that reads a varlock function's item by searching, as the plugin's CLI does, where an EnvBridge reference names a
 * place instead (Bitwarden: `bwp()` reads `bw get item <query>`, and `field=totp` is the stored seed, not a code).
 */
interface VarlockItemSearch {
    /**
     * The value of [field] of the one item [query] finds, or null when it finds none. Blocking network I/O.
     *
     * @param fresh read current values (a launch), not the cached ones
     * @throws cz.xprees.secrets.core.provider.SecretProviderException when several items match or the item has no such value
     */
    fun varlockItemField(query: String, field: String, fresh: Boolean): String?

    /**
     * Where the item [query] found in the last [varlockItemField] lives, as a reference of this provider (labels and the launch
     * summary), or null to label it with the call's own reference. No I/O.
     */
    fun varlockItemReference(query: String, field: String): SecretReference? = null
}

/** The instance a function names when it names none (varlock's own name for it). */
const val DEFAULT_INSTANCE = "_default"

/**
 * A compiled varlock value: the env-spec AST with string interpolation expanded (`"a-${B}"` is `concat("a-", ref(B))`), the
 * functions EnvBridge supports, and secret functions waiting for their arguments. Nothing here holds a secret value.
 */
sealed interface VarlockExpr {
    /** A string, or (unquoted `true` / `false`) a boolean. */
    data class Text(val value: String, val bool: Boolean? = null) : VarlockExpr

    /** No value (`KEY=`, unquoted `undefined`). */
    data object Undefined : VarlockExpr

    data class Ref(val name: String) : VarlockExpr

    /** A function EnvBridge evaluates itself: `concat`, `fallback`, `forEnv`, `eq`, `if`, `ifs`, `not`, `and`, `or`, `isEmpty`. */
    data class Pure(val function: String, val args: List<VarlockExpr>) : VarlockExpr

    /** A secret manager function (`infisical(…)`, `vaultSecret(…)`, …), resolved through an EnvBridge connection. */
    data class Secret(val call: SecretCall) : VarlockExpr
}

/**
 * A secret function call: [positional] are the arguments after the instance ID (if any), [named] the `key=value` ones.
 * [itemKey] is the item it is the value of (the default secret name of `infisical()`, `vaultSecret()`, …).
 */
data class SecretCall(
    val function: String,
    val provider: VarlockProvider,
    val instance: String,
    val positional: List<VarlockExpr>,
    val named: Map<String, VarlockExpr>,
    val itemKey: String,
)

/** Why a varlock value can't be resolved. [args] hold names (keys, functions, paths), never values. */
data class VarlockProblem(val code: Code, val key: String?, val args: List<String> = emptyList()) {
    enum class Code {
        /** A function EnvBridge never runs from the IDE (args: function, reason [RefusalReason]). */
        REFUSED,

        /** A function EnvBridge doesn't evaluate (args: function, and an [UnsupportedReason] when there is more to say). */
        UNSUPPORTED,

        /** A supported function with arguments EnvBridge can't use (args: function, detail). */
        INVALID_CALL,

        /** A function names an instance no `@init…(id=…)` declares (args: function, instance). */
        UNKNOWN_INSTANCE,

        /** Items that refer to each other in a circle (args: the keys). */
        CYCLE,

        /** `forEnv(…)` without a current environment. */
        NO_ENVIRONMENT,

        /** A secret the function names doesn't exist (args: function, where it was looked for). */
        MISSING_SECRET,

        /** `@setValuesBulk(…)`: bulk loading isn't supported (args: the resolver it names, `infisicalBulk()`, …). */
        BULK,

        /** `@import(…)` names a file outside the project (args: path). */
        IMPORT_OUTSIDE,

        /** `@import(…)` names a file that doesn't exist (without `allowMissing=true`) or a directory (args: path). */
        IMPORT_MISSING,

        /** `@currentEnv` or an `@init…` argument depends on a secret function (args: decorator). */
        SECRET_IN_DECORATOR,

        /** An instance declares a URL (or region) no EnvBridge connection has (args: provider display, URL). */
        NO_CONNECTION,
    }

    /** Why a function is refused. CREDENTIAL: `vaultToken()` would hand a sign-in token to the process. */
    enum class RefusalReason { COMMAND, KEYCHAIN, LOCAL_ENCRYPTION, OTP, CREDENTIAL }

    /** Why a function is unsupported, when there is more to say than that. */
    enum class UnsupportedReason {
        /** `awsParam()`: AWS Systems Manager Parameter Store, for which EnvBridge has no provider. */
        SSM,

        /** A bulk loader (`infisicalBulk()`, `dopplerBulk()`, `opLoadEnvironment()`) as a value: it only works in `@setValuesBulk(…)`. */
        BULK_ONLY,
    }
}

/** Thrown while evaluating; carries the problem (no value). */
class VarlockException(val problem: VarlockProblem) : RuntimeException("${problem.code} ${problem.key.orEmpty()} ${problem.args}")

/**
 * One secret a value was made from: the reference it was read through and the secret's value (to mask it in consoles on its
 * own, also when it is only a part of the final value). `toString` leaves the value out.
 */
class SecretUse(val reference: SecretReference, val scope: SecretScope, val value: String) {
    override fun equals(other: Any?): Boolean = other is SecretUse && other.reference == reference && other.scope == scope && other.value == value

    override fun hashCode(): Int = (reference.hashCode() * 31 + scope.hashCode()) * 31 + value.hashCode()

    override fun toString(): String = "SecretUse(${reference.format()})"
}

/**
 * A value while evaluating: a string, a boolean or null (undefined), and the secrets it was made from. `toString` leaves the
 * value out.
 */
class VarlockValue(val value: Any?, val secrets: Set<SecretUse> = emptySet()) {
    /** The value as the process gets it (booleans as `true` / `false`), or null when undefined. */
    val text: String? get() = value?.toString()

    /** varlock's truthiness: undefined, false and "" are false. */
    val truthy: Boolean get() = value != null && value != false && value != ""

    override fun toString(): String = "VarlockValue(${if (value == null) "undefined" else "…"}, secrets=${secrets.size})"

    companion object {
        val UNDEFINED = VarlockValue(null)
    }
}
