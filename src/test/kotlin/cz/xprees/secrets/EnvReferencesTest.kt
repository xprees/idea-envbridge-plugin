package cz.xprees.secrets

import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.reference.SecretReference
import cz.xprees.secrets.core.resolve.EnvReferences
import cz.xprees.secrets.core.resolve.EnvResolution
import cz.xprees.secrets.core.resolve.ProdGuard
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test

class EnvReferencesTest {
    private val schemes = listOf("infisical")

    private fun names(text: String) = EnvReferences.find(text, schemes).map { it.name }

    @Test
    fun `variable reads in many languages`() {
        assertThat(names("""String a = System.getenv("JAVA_KEY");""")).containsExactly("JAVA_KEY")
        assertThat(names("""val b = System.getenv("KOTLIN_KEY")""")).containsExactly("KOTLIN_KEY")
        assertThat(names("""const c = process.env.NODE_KEY + process.env["BRACKET_KEY"]""")).containsExactly("NODE_KEY", "BRACKET_KEY")
        assertThat(names("""Bun.env.BUN_KEY; import.meta.env.VITE_KEY; Deno.env.get("DENO_KEY")""")).containsExactly("BUN_KEY", "VITE_KEY", "DENO_KEY")
        assertThat(names("""os.environ["PY_KEY"]; os.environ.get('PY_GET'); os.getenv("PY_GETENV")""")).containsExactly("PY_KEY", "PY_GET", "PY_GETENV")
        assertThat(names("""v := os.Getenv("GO_KEY"); w, _ := os.LookupEnv("GO_LOOKUP")""")).containsExactly("GO_KEY", "GO_LOOKUP")
        assertThat(names("""Environment.GetEnvironmentVariable("DOTNET_KEY")""")).containsExactly("DOTNET_KEY")
        assertThat(names("""ENV["RUBY_KEY"]; ENV.fetch("RUBY_FETCH")""")).containsExactly("RUBY_KEY", "RUBY_FETCH")
        assertThat(names("""std::env::var("RUST_KEY"); env("LARAVEL_KEY")""")).containsExactly("RUST_KEY", "LARAVEL_KEY")
        assertThat(names("""password: ${'$'}{DB_PASSWORD}\nurl: ${'$'}{DB_URL:jdbc:h2:mem}""")).containsExactly("DB_PASSWORD", "DB_URL")
    }

    @Test
    fun `secret references and ranges`() {
        val text = """DB=infisical://prod:backend/DB_PASSWORD"""
        val found = EnvReferences.find(text, schemes).single()
        assertThat(found.kind).isEqualTo(EnvReferences.Kind.REFERENCE)
        assertThat(found.name).isEqualTo("DB_PASSWORD")
        assertThat(found.reference!!.environment).isEqualTo("prod")
        assertThat(text.substring(found.start, found.end)).isEqualTo("infisical://prod:backend/DB_PASSWORD")
        // scope imports name no key
        assertThat(names("X=infisical://*")).isEmpty()
        assertThat(names("not.process.env")).isEmpty()
    }

    @Test
    fun `completion contexts`() {
        fun prefix(line: String) = EnvReferences.completionPrefix(line, schemes)
        assertThat(prefix("""System.getenv("DB_""")).isEqualTo("DB_")
        assertThat(prefix("""process.env.""")).isEqualTo("")
        assertThat(prefix("""os.environ["""")).isEqualTo("")
        assertThat(prefix("""url: ${'$'}{""")).isEqualTo("")
        assertThat(prefix("""DB=infisical://prod:backend/DB""")).isEqualTo("DB")
        assertThat(prefix("""DB=infisical://""")).isEqualTo("")
        assertThat(prefix("""val x = "DB_""")).isNull()
        assertThat(prefix("""System.getenv("DB_PASSWORD")""")).isNull()
    }

    /** ENV-17: the `KEY=` extent was a regex that backtracked quadratically on a long run of blanks; a hostile file froze the IDE. */
    @Test(timeout = 2_000)
    fun `a long run of blanks after a reference doesn't hang (ENV-17)`() {
        // over the line cap: skipped
        EnvReferences.find("K=infisical://" + " \t".repeat(16_000) + "\"", schemes)
        // under the line cap, many times over (the old regex took seconds for one such line)
        val line = "K=infisical://" + " \t".repeat(4_000) + "\"\n"
        assertThat(EnvReferences.find(line.repeat(60), schemes)).isEmpty()
        // the hand-written scan itself is linear, whatever the length
        assertThat(EnvReferences.assignmentValue("K=infisical://A" + " \t".repeat(500_000) + "x", "infisical")).isNotNull()
        assertThat(EnvReferences.assignmentValue("K=infisical://A" + " \t".repeat(500_000) + "\"", "infisical")).isNull()
    }

    @Test
    fun `the KEY= extent keeps its meaning (ENV-17)`() {
        fun value(line: String, scheme: String = "op") = EnvReferences.assignmentValue(line, scheme)?.let { line.substring(it.first, it.last + 1) }
        assertThat(value("API=op://Private/Stripe/api key")).isEqualTo("op://Private/Stripe/api key")
        assertThat(value("  export API = op://Private/Stripe/api key   # the key  ")).isEqualTo("op://Private/Stripe/api key")
        assertThat(value("API=OP://v/i/f#x")).isEqualTo("OP://v/i/f#x")
        assertThat(value("API=op://v/i/f \t")).isEqualTo("op://v/i/f")
        assertThat(value("API=op://v/i/a b # c \"quoted\"")).isEqualTo("op://v/i/a b")
        assertThat(value("API=op://v/i/a \"b\"")).isNull()
        assertThat(value("API=\"op://v/i/f\"")).isNull()
        assertThat(value("1API=op://v/i/f")).isNull()
        assertThat(value("exportAPI=op://v/i/f")).isEqualTo("op://v/i/f")
        assertThat(value("API=infisical://K", "op")).isNull()
        // found in a file, at the right offsets, with CRLF and over several lines
        val text = "# x\r\nA=infisical://K1 # c\r\nB=\"infisical://dev:K2\"\r\${PLACE}\n"
        val found = EnvReferences.find(text, schemes)
        assertThat(found.map { text.substring(it.start, it.end) }).containsExactly("infisical://K1", "infisical://dev:K2", "PLACE")
        // a line over the cap isn't scanned; the next one is
        val long = "X=" + "a".repeat(EnvReferences.MAX_LINE_LENGTH) + " \${SKIPPED}\n\${KEPT}"
        assertThat(names(long)).containsExactly("KEPT")
    }

    @Test
    fun `prod guard patterns`() {
        assertThat(ProdGuard.matches("prod", "prod*, live*")).isTrue()
        assertThat(ProdGuard.matches("Production", "prod*")).isTrue()
        assertThat(ProdGuard.matches("live-eu", "prod*, live*")).isTrue()
        assertThat(ProdGuard.matches("dev", "prod*, live*")).isFalse()
        assertThat(ProdGuard.matches("preprod", "prod*")).isFalse()
        // the default covers Doppler's production configs (prd, prd_eu) too
        val default = cz.xprees.secrets.core.settings.SecretsAppSettings.DEFAULT_PROD_GUARD_PATTERN
        assertThat(listOf("prod", "production-eu", "prd", "prd_eu", "live").all { ProdGuard.matches(it, default) }).isTrue()
        assertThat(listOf("dev", "stg", "preprod").none { ProdGuard.matches(it, default) }).isTrue()
        assertThat(ProdGuard.matches("stage1", "stage?")).isTrue()
        assertThat(ProdGuard.matches("prod", "")).isFalse()
    }

    @Test
    fun `prod guard matches suffix names by token (ENV-14)`() {
        val default = cz.xprees.secrets.core.settings.SecretsAppSettings.DEFAULT_PROD_GUARD_PATTERN
        // names the plugin builds itself (`<worker>-<env>`) and other separators
        listOf("worker:api-production", "api-production", "api_prod", "eu.live", "team/prd", "store:payments-prod", "API-PROD")
            .forEach { assertThat(ProdGuard.matches(it, default)).describedAs(it).isTrue() }
        // a token is matched whole: `preprod` is not `prod*`
        listOf("preprod", "worker:api-preprod", "nonprod-eu", "dev", "worker:api-staging")
            .forEach { assertThat(ProdGuard.matches(it, default)).describedAs(it).isFalse() }
        // the whole name is still matched, so a glob across separators keeps working
        assertThat(ProdGuard.matches("eu-live", "eu-*")).isTrue()
        assertThat(ProdGuard.tokens("worker:api-production")).containsExactly("worker", "api", "production")
    }

    @Test
    fun `local overrides replace secrets only`() {
        val scope = SecretScope("p", "prod")
        val reference = SecretReference("infisical", "DB")
        val result = EnvResolution.Result(
            environment = mapOf("DB" to "team", "PLAIN" to "x", "API" to "key"),
            sources = mapOf(
                "DB" to EnvResolution.Source.Reference(reference, scope),
                "PLAIN" to EnvResolution.Source.Explicit,
                "API" to EnvResolution.Source.Scope(SecretReference("infisical", null), scope, "/"),
            ),
        )
        val overridden = result.withOverrides(mapOf("DB" to "mine", "PLAIN" to "nope", "MISSING" to "x"))
        assertThat(overridden.environment).containsEntry("DB", "mine").containsEntry("PLAIN", "x").doesNotContainKey("MISSING")
        assertThat(overridden.sources["DB"]).isInstanceOf(EnvResolution.Source.LocalOverride::class.java)
        assertThat(overridden.environments).containsExactly("prod")
        assertThat(overridden.secretValues).contains("mine", "key").doesNotContain("x")
    }

    @Test
    fun `a dotenv binding comment and a letters-only value take a scheme`() {
        val comment = EnvReferences.SchemePlace.COMMENT
        val value = EnvReferences.SchemePlace.VALUE
        assertThat(EnvReferences.schemeCompletion("KEY= #")).isEqualTo(comment to "")
        assertThat(EnvReferences.schemeCompletion("KEY= # inf")).isEqualTo(comment to "inf")
        assertThat(EnvReferences.schemeCompletion("KEY=#dop")).isEqualTo(comment to "dop")
        assertThat(EnvReferences.schemeCompletion("export KEY=local-fallback # ")).isEqualTo(comment to "")
        assertThat(EnvReferences.schemeCompletion("KEY=\"a # b\" # v")).isEqualTo(comment to "v")
        assertThat(EnvReferences.schemeCompletion("KEY=")).isEqualTo(value to "")
        assertThat(EnvReferences.schemeCompletion("KEY=inf")).isEqualTo(value to "inf")
        // Not a comment: the value a#b, a comment line, a decorator, a quoted value still open, a value with digits
        assertThat(EnvReferences.schemeCompletion("KEY=a#b")).isNull()
        assertThat(EnvReferences.schemeCompletion("# just a comment")).isNull()
        assertThat(EnvReferences.schemeCompletion("KEY= # @req")).isNull()
        assertThat(EnvReferences.schemeCompletion("KEY=\"a #")).isNull()
        assertThat(EnvReferences.schemeCompletion("PORT=80")).isNull()
        assertThat(EnvReferences.schemeCompletion("KEY= # infisical://")).isNull()
    }
}
