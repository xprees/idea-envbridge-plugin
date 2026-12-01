package cz.xprees.secrets

import cz.xprees.secrets.core.resolve.DotEnvComparison
import cz.xprees.secrets.core.resolve.DotEnvComparison.State
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test

class DotEnvComparisonTest {
    private val schemes = listOf("infisical", "vault")

    @Test
    fun `files are ordered with dot env first and templates last`() {
        assertThat(DotEnvComparison.order(listOf(".env.production", ".env.example", ".env.local", ".env", ".env.development", ".env.sample")))
            .containsExactly(".env", ".env.local", ".env.development", ".env.production", ".env.example", ".env.sample")
    }

    @Test
    fun `templates are recognized by name`() {
        listOf(".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema", ".env.defaults", ".env.local.example", "example.env").forEach {
            assertThat(DotEnvComparison.isTemplate(it)).describedAs(it).isTrue()
        }
        listOf(".env", ".env.local", ".env.production", "app.env").forEach {
            assertThat(DotEnvComparison.isTemplate(it)).describedAs(it).isFalse()
        }
        assertThat(DotEnvComparison.isEnvFile("environment.ts")).isFalse()
    }

    @Test
    fun `keys by files with present, missing, reference, binding and empty cells`() {
        val table = DotEnvComparison.compare(
            mapOf(
                ".env.production" to "DB_PASSWORD=infisical://prod:DB_PASSWORD\nAPI_KEY=\nONLY_PROD=x\n",
                ".env" to "DB_PASSWORD=s3cret\nAPI_KEY=abc # infisical://API_KEY\nDEBUG=true\n",
                ".env.example" to "DB_PASSWORD=\nAPI_KEY=\nDEBUG=\n",
            ),
            schemes,
        )
        assertThat(table.columns.map { it.fileName }).containsExactly(".env", ".env.production", ".env.example")
        assertThat(table.columns.map { it.template }).containsExactly(false, false, true)
        val rows = table.rows.associateBy { it.key }
        assertThat(rows.keys).containsExactly("API_KEY", "DB_PASSWORD", "DEBUG", "ONLY_PROD")
        assertThat(rows.getValue("DB_PASSWORD").cells).containsExactly(
            DotEnvComparison.Cell(State.PLAINTEXT),
            DotEnvComparison.Cell(State.REFERENCE, "infisical://prod:DB_PASSWORD"),
            DotEnvComparison.Cell(State.EMPTY),
        )
        // A binding comment counts as a reference (the value is only a local fallback)
        assertThat(rows.getValue("API_KEY").cells.map { it.state }).containsExactly(State.REFERENCE, State.EMPTY, State.EMPTY)
        assertThat(rows.getValue("API_KEY").cells.first().reference).isEqualTo("infisical://API_KEY")
        assertThat(rows.getValue("ONLY_PROD").cells.map { it.state }).containsExactly(State.MISSING, State.PLAINTEXT, State.MISSING)
        // Differences: missing somewhere, or a reference here and plaintext there
        assertThat(table.differing.map { it.key }).containsExactly("DB_PASSWORD", "DEBUG", "ONLY_PROD")
    }

    @Test
    fun `plaintext values never reach the table`() {
        val table = DotEnvComparison.compare(mapOf(".env" to "TOKEN=\"very-secret-value\"\n", ".env.local" to "TOKEN=other-secret\n"), schemes)
        assertThat(table.toString()).doesNotContain("very-secret-value").doesNotContain("other-secret")
        assertThat(table.differing).isEmpty()
    }

    @Test
    fun `a custom reference predicate decides what is a reference`() {
        val table = DotEnvComparison.compare(mapOf(".env" to "A=infisical()\nB=x\n"), schemes) { it.endsWith("()") }
        assertThat(table.rows.map { it.cells.single() }).containsExactly(DotEnvComparison.Cell(State.REFERENCE, "infisical()"), DotEnvComparison.Cell(State.PLAINTEXT))
    }

    @Test
    fun `no files, no columns`() {
        val table = DotEnvComparison.compare(emptyMap(), schemes)
        assertThat(table.columns).isEmpty()
        assertThat(table.rows).isEmpty()
    }
}
