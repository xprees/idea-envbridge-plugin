package cz.xprees.secrets

import cz.xprees.secrets.core.resolve.DotEnvTemplates
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test

/** `.env` templates: which names count, which keys are required, merging new keys and making a `.env` from a template. */
class DotEnvTemplatesTest {
    private val schemes = listOf("infisical", "vault")

    @Test
    fun `template names`() {
        listOf(".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", "sample.env", ".env.local.example", "app.example.env", ".ENV.EXAMPLE")
            .forEach { assertThat(DotEnvTemplates.isTemplate(it)).describedAs(it).isTrue() }
        listOf(".env", ".env.local", ".env.production", ".env.schema", "app.env", ".env.examples", "example", ".env.example.ts", "env.example")
            .forEach { assertThat(DotEnvTemplates.isTemplate(it)).describedAs(it).isFalse() }
        assertThat(DotEnvTemplates.DEFAULT_NAME).isEqualTo(".env.example")
    }

    @Test
    fun `keys without a value are required, placeholders optional, decorators decide`() {
        val text = """
            # Database
            DB_PASSWORD=
            EMPTY_QUOTED=""
            PORT=3000
            API_URL=https://api.example.com # the public API
            BOUND= # infisical://BOUND
            # @optional
            DEBUG=
            # @required
            REGION=eu-west-1
            export EXPORTED=
            DB_PASSWORD=
        """.trimIndent()
        val keys = DotEnvTemplates.keys(text).associateBy { it.name }
        assertThat(keys.keys).containsExactly("EMPTY_QUOTED", "PORT", "API_URL", "BOUND", "DEBUG", "REGION", "EXPORTED", "DB_PASSWORD")
        assertThat(DotEnvTemplates.requiredKeys(text)).containsExactly("EMPTY_QUOTED", "BOUND", "REGION", "EXPORTED", "DB_PASSWORD")
        val port = keys.getValue("PORT")
        assertThat(text.substring(port.start, port.end)).isEqualTo("PORT")
    }

    @Test
    fun `merge appends missing keys without values and keeps everything else`() {
        val template = "# Settings\nPORT=3000\n\n# Optional\n# DEBUG=\nOLD_KEY=\n"
        val merged = DotEnvTemplates.merge(template, listOf("PORT", "DB_PASSWORD", "DEBUG", "API_KEY", "DB_PASSWORD"))
        assertThat(merged).isEqualTo("# Settings\nPORT=3000\n\n# Optional\n# DEBUG=\nOLD_KEY=\nDB_PASSWORD=\nAPI_KEY=\n")
        assertThat(DotEnvTemplates.missing(template, listOf("PORT", "DEBUG", "NEW"))).containsExactly("NEW")
        // Nothing to add: unchanged, byte for byte (no newline added either)
        assertThat(DotEnvTemplates.merge("A=1", listOf("A"))).isEqualTo("A=1")
        assertThat(DotEnvTemplates.merge("A=1", listOf("B"))).isEqualTo("A=1\nB=\n")
        assertThat(DotEnvTemplates.merge("A=1\r\n", listOf("B"))).isEqualTo("A=1\r\nB=\r\n")
        assertThat(DotEnvTemplates.merge(null, listOf("A", "B"))).isEqualTo("A=\nB=\n")
        assertThat(DotEnvTemplates.merge("", emptyList())).isEmpty()
    }

    @Test
    fun `instantiate binds secrets with comments and keeps placeholders`() {
        val template = "# Database\nDB_PASSWORD=\nAPI_KEY=change-me # get one from the dashboard\nPORT=3000\nexport TOKEN=\"\"\n" +
            "REF=infisical://REF\nALREADY= # vault://x/ALREADY\nMULTI=\"line one\nline two\"\n"
        val references = mapOf(
            "DB_PASSWORD" to "infisical://DB_PASSWORD", "API_KEY" to "infisical://API_KEY", "TOKEN" to "infisical://TOKEN",
            "REF" to "infisical://other", "ALREADY" to "infisical://ALREADY", "MULTI" to "infisical://MULTI",
        )
        assertThat(DotEnvTemplates.instantiate(template, references, schemes)).isEqualTo(
            "# Database\nDB_PASSWORD= # infisical://DB_PASSWORD\nAPI_KEY= # infisical://API_KEY\nPORT=3000\nexport TOKEN= # infisical://TOKEN\n" +
                "REF=infisical://REF\nALREADY= # vault://x/ALREADY\nMULTI=\"line one\nline two\"\n",
        )
        assertThat(DotEnvTemplates.instantiate("A=x", emptyMap(), schemes)).isEqualTo("A=x")
    }
}
