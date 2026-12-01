package cz.xprees.secrets

import cz.xprees.secrets.core.envspec.EnvFileNames
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test

/** Environments <-> `.env.[name]` file names: built-in aliases, the project's table, precedence and file names back to environments. */
class EnvFileNamesTest {
    private val default = EnvFileNames.DEFAULT

    @Test
    fun `built-in aliases work in both directions, the own name first`() {
        assertThat(default.suffixesFor("dev")).containsExactly("dev", "development")
        assertThat(default.suffixesFor("development")).containsExactly("development", "dev")
        assertThat(default.suffixesFor("prod")).containsExactly("prod", "production")
        assertThat(default.suffixesFor("production")).containsExactly("production", "prod")
        assertThat(default.suffixesFor("staging")).containsExactly("staging", "stage")
        assertThat(default.suffixesFor("test")).containsExactly("test", "testing")
        assertThat(default.suffixesFor("Prod")).containsExactly("Prod", "production")
        assertThat(default.suffixesFor("qa")).containsExactly("qa")
        // Not file name parts: nothing
        assertThat(default.suffixesFor("../etc")).isEmpty()
        assertThat(default.suffixesFor("local")).isEmpty()
        assertThat(default.suffixesFor("schema")).isEmpty()
        assertThat(default.suffixesFor("example")).isEmpty()
    }

    @Test
    fun `the project's table replaces the aliases of its environments`() {
        val names = EnvFileNames(mapOf("prod" to listOf("live", "production"), "dev" to listOf("dev"), "qa" to listOf("test")))
        assertThat(names.suffixesFor("prod")).containsExactly("prod", "live", "production")
        // dev -> dev turns the aliases off
        assertThat(names.suffixesFor("dev")).containsExactly("dev")
        assertThat(names.suffixesFor("qa")).containsExactly("qa", "test")
        // Other environments keep the built-in aliases
        assertThat(names.suffixesFor("staging")).containsExactly("staging", "stage")
    }

    @Test
    fun `file names map back to environments of the project`() {
        val known = listOf("dev", "prod", "staging")
        assertThat(default.environmentFor(".env.production", known)).isEqualTo("prod")
        assertThat(default.environmentFor(".env.production.local", known)).isEqualTo("prod")
        assertThat(default.environmentFor(".env.prod", known)).isEqualTo("prod")
        assertThat(default.environmentFor(".env.development", known)).isEqualTo("dev")
        assertThat(default.environmentFor(".env.stage", known)).isEqualTo("staging")
        assertThat(default.environmentFor(".env.PRODUCTION", known)).isEqualTo("prod")
        // Names with the environment before .env
        assertThat(default.environmentFor("production.env", known)).isEqualTo("prod")
        assertThat(default.environmentFor("staging.local.env", known)).isEqualTo("staging")
        // Defaults files are no environment even when one is named so
        assertThat(default.environmentFor(".env.defaults", listOf("defaults"))).isNull()
        assertThat(default.environmentFor(".env.schema", listOf("schema"))).isNull()
        // The project's own name wins over an alias
        assertThat(default.environmentFor(".env.production", listOf("prod", "production"))).isEqualTo("production")
        assertThat(default.environmentFor(".env.prod", listOf("production", "prod"))).isEqualTo("prod")
        // No environment part, templates, unknown suffixes, not .env files
        for (name in listOf(".env", ".env.local", ".env.schema", ".env.example", ".env.sample", ".env.template", ".env.dist",
            ".env.production.example", ".env.example.local", ".env.defaults", ".env.qa", "app.env", ".envrc", ".env.")) {
            assertThat(default.environmentFor(name, known)).describedAs(name).isNull()
        }
        // Nothing known: nothing (current behaviour)
        assertThat(default.environmentFor(".env.production", emptyList())).isNull()
        // The table
        val names = EnvFileNames(mapOf("prod" to listOf("live")))
        assertThat(names.environmentFor(".env.live", known)).isEqualTo("prod")
        assertThat(names.environmentFor(".env.production", known)).isNull()
        assertThat(names.environmentFor(".env.prod.local", known)).isEqualTo("prod")
    }

    @Test
    fun `suffixes of file names`() {
        assertThat(EnvFileNames.suffixOf(".env.production")).isEqualTo("production")
        assertThat(EnvFileNames.suffixOf(".env.eu.prod.local")).isEqualTo("eu.prod")
        assertThat(EnvFileNames.suffixOf(".env.local")).isNull()
        assertThat(EnvFileNames.suffixOf(".env.local.local")).isNull()
        assertThat(EnvFileNames.suffixOf(".env")).isNull()
        assertThat(EnvFileNames.isTemplate(".env.example")).isTrue()
        assertThat(EnvFileNames.isTemplate(".env.prod.sample")).isTrue()
        assertThat(EnvFileNames.isTemplate(".env.prod")).isFalse()
        // One definition of templates: the same words as DotEnvTemplates; defaults files aren't templates
        assertThat(EnvFileNames.TEMPLATES).containsExactlyInAnyOrderElementsOf(cz.xprees.secrets.core.resolve.DotEnvTemplates.SUFFIXES)
        assertThat(EnvFileNames.isTemplate(".env.defaults")).isFalse()
        assertThat(cz.xprees.secrets.core.resolve.DotEnvTemplates.isDefaults(".env.defaults")).isTrue()
        assertThat(EnvFileNames.suffixOf("production.local.env")).isEqualTo("production")
        assertThat(EnvFileNames.suffixOf("example.env")).isNull()
    }

    @Test
    fun `the stored table is parsed, formatted and validated`() {
        val text = "prod = production, live\n\n dev=development\nbad = ../x\nqa =\n"
        assertThat(EnvFileNames.parse(text)).containsExactly(
            java.util.Map.entry("prod", listOf("production", "live")),
            java.util.Map.entry("dev", listOf("development")),
        )
        assertThat(EnvFileNames.format(EnvFileNames.parse(text))).isEqualTo("prod = production, live\ndev = development")
        assertThat(EnvFileNames.problems(EnvFileNames.rows(text))).containsExactly(
            "bad: '../x' can't be a file name part (.env.../x)",
            "qa: no file suffix",
        )
        assertThat(EnvFileNames.problems(listOf("prod" to listOf("local"), "prod" to listOf("x.local"), "a b" to listOf("ok"))))
            .containsExactly(
                "prod: 'local' can't be a file name part (.env.local)",
                "prod is listed twice",
                "prod: 'x.local' can't be a file name part (.env.x.local)",
                "'a b' is not an environment name",
            )
        assertThat(EnvFileNames.isValidSuffix("eu.prod")).isTrue()
        assertThat(EnvFileNames.isValidSuffix("prod-2")).isTrue()
        assertThat(EnvFileNames.isValidSuffix("a/b")).isFalse()
        assertThat(EnvFileNames.isValidSuffix("..")).isFalse()
        assertThat(EnvFileNames.isValidSuffix("example")).isFalse()
    }
}
