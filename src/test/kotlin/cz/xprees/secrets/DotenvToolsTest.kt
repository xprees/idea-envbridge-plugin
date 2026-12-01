package cz.xprees.secrets

import cz.xprees.secrets.run.DotenvTools
import cz.xprees.secrets.run.DotenvTools.Command
import cz.xprees.secrets.run.DotenvTools.Tool
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test

/** Which `.env` files a Node.js tool loads, from its command line and package.json scripts. */
class DotenvToolsTest {
    private fun detect(command: String, env: Map<String, String> = emptyMap(), packageJson: String? = null) =
        DotenvTools.detect(Command(command, packageJson), env)

    private fun files(command: String, env: Map<String, String> = emptyMap(), packageJson: String? = null) = detect(command, env, packageJson)?.files

    @Test
    fun `vite modes`() {
        val development = listOf(".env", ".env.local", ".env.development", ".env.development.local")
        val production = listOf(".env", ".env.local", ".env.production", ".env.production.local")
        assertThat(files("vite")).isEqualTo(development)
        assertThat(files("vite dev")).isEqualTo(development)
        assertThat(files("vite serve --port 3000")).isEqualTo(development)
        assertThat(files("vite build")).isEqualTo(production)
        assertThat(files("vite preview")).isEqualTo(production)
        assertThat(files("vite build --mode staging")).containsExactly(".env", ".env.local", ".env.staging", ".env.staging.local")
        assertThat(files("vite --mode=staging")).contains(".env.staging")
        assertThat(files("vite -m qa")).contains(".env.qa")
        assertThat(detect("vite build --mode staging")).isEqualTo(DotenvTools.Detected(Tool.VITE, "staging", listOf(".env", ".env.local", ".env.staging", ".env.staging.local")))
        // A mode that isn't a file name part: only the generic files
        assertThat(files("vite --mode ../x")).containsExactly(".env", ".env.local")
        // Through runners, paths and shells
        assertThat(files("npx vite build")).isEqualTo(production)
        assertThat(files("pnpm exec vite build")).isEqualTo(production)
        assertThat(files("pnpm vite build")).isEqualTo(production)
        assertThat(files("tsc -b && vite build")).isEqualTo(production)
        assertThat(files("node node_modules/vite/bin/vite.js build")).isEqualTo(production)
        assertThat(files("node_modules/.bin/vite")).isEqualTo(development)
        assertThat(files("cross-env FOO=1 vite build --mode \"my mode\"")).containsExactly(".env", ".env.local")
    }

    @Test
    fun `next modes, test skips env local`() {
        assertThat(files("next dev")).containsExactly(".env", ".env.development", ".env.local", ".env.development.local")
        assertThat(files("next")).containsExactly(".env", ".env.development", ".env.local", ".env.development.local")
        assertThat(files("next build")).containsExactly(".env", ".env.production", ".env.local", ".env.production.local")
        assertThat(files("next start -p 3000")).containsExactly(".env", ".env.production", ".env.local", ".env.production.local")
        assertThat(files("NODE_ENV=test next dev")).containsExactly(".env", ".env.test", ".env.test.local")
        assertThat(files("cross-env NODE_ENV=test next build")).containsExactly(".env", ".env.test", ".env.test.local")
        assertThat(files("next build", mapOf("NODE_ENV" to "test"))).containsExactly(".env", ".env.test", ".env.test.local")
        assertThat(files("next lint")).isNull()
    }

    @Test
    fun `nuxt reads env or its dotenv option`() {
        assertThat(files("nuxt dev")).containsExactly(".env")
        assertThat(files("nuxi build")).containsExactly(".env")
        assertThat(files("nuxt dev --dotenv .env.staging")).containsExactly(".env.staging")
        assertThat(files("nuxt dev --dotenv=../shared/.env")).containsExactly("../shared/.env")
        assertThat(files("node node_modules/@nuxt/cli/bin/nuxi.mjs dev")).containsExactly(".env")
        assertThat(detect("nuxt dev")!!.tool).isEqualTo(Tool.NUXT)
    }

    @Test
    fun `create react app`() {
        assertThat(files("react-scripts start")).containsExactly(".env", ".env.development", ".env.local", ".env.development.local")
        assertThat(files("react-scripts build")).containsExactly(".env", ".env.production", ".env.local", ".env.production.local")
        assertThat(files("react-scripts test --watchAll=false")).containsExactly(".env", ".env.test", ".env.test.local")
        assertThat(files("react-scripts eject")).isNull()
    }

    @Test
    fun `dotenv-flow by preload or dependency, NODE_ENV picks the mode`() {
        assertThat(files("node -r dotenv-flow/config server.js")).containsExactly(".env.defaults", ".env", ".env.local")
        assertThat(files("node --require=dotenv-flow/config server.js", mapOf("NODE_ENV" to "production")))
            .containsExactly(".env.defaults", ".env", ".env.local", ".env.production", ".env.production.local")
        assertThat(files("NODE_ENV=test node -r dotenv-flow/config server.js")).containsExactly(".env.defaults", ".env", ".env.test", ".env.test.local")
        val flow = """{"dependencies":{"dotenv-flow":"^4.0.0"}}"""
        assertThat(files("node server.js", mapOf("NODE_ENV" to "staging"), flow)).contains(".env.staging")
        assertThat(files("node server.js", packageJson = """{"dependencies":{"dotenv":"16"}}""")).isNull()
        // A recognised tool wins over the dependency
        assertThat(detect("vite", packageJson = flow)!!.tool).isEqualTo(Tool.VITE)
    }

    @Test
    fun `unrecognised commands keep the default`() {
        assertThat(files("node server.js")).isNull()
        assertThat(files("tsc")).isNull()
        assertThat(files("")).isNull()
        assertThat(files("webpack serve")).isNull()
    }

    @Test
    fun `npm scripts from package json, nested scripts and arguments`() {
        val packageJson = """
            {"scripts": {
              "dev": "vite",
              "build": "tsc -b && vite build",
              "build:staging": "npm run build -- --mode staging",
              "start": "pnpm dev:next",
              "dev:next": "next dev",
              "web": "yarn build:staging",
              "loop": "npm run loop"
            }}
        """.trimIndent()
        assertThat(DotenvTools.npmCommand(packageJson, "dev")).isEqualTo("vite")
        assertThat(DotenvTools.npmCommand(packageJson, "dev", "-- --mode staging")).isEqualTo("vite --mode staging")
        assertThat(DotenvTools.npmCommand(packageJson, "dev", "--mode staging")).isEqualTo("vite --mode staging")
        assertThat(DotenvTools.npmCommand(packageJson, "build:staging")).isEqualTo("tsc -b && vite build --mode staging")
        assertThat(DotenvTools.npmCommand(packageJson, "start")).isEqualTo("next dev")
        assertThat(DotenvTools.npmCommand(packageJson, "web")).isEqualTo("tsc -b && vite build --mode staging")
        assertThat(DotenvTools.npmCommand(packageJson, "loop")).isEqualTo("npm run loop")
        assertThat(DotenvTools.npmCommand(packageJson, "missing")).isNull()
        assertThat(DotenvTools.npmCommand("not json", "dev")).isNull()

        fun scriptFiles(script: String, arguments: String = "") = files(DotenvTools.npmCommand(packageJson, script, arguments)!!, packageJson = packageJson)
        assertThat(scriptFiles("build:staging")).contains(".env.staging")
        assertThat(scriptFiles("dev", "-- --mode production")).contains(".env.production")
        assertThat(scriptFiles("start")).contains(".env.development")
    }

    @Test
    fun `tokenizing like a shell`() {
        assertThat(DotenvTools.tokenize("""a "b c" 'd e' f\ g&&h;i|j""")).containsExactly("a", "b c", "d e", "f g", "&&", "h", ";", "i", "|", "j")
        assertThat(DotenvTools.quote("plain")).isEqualTo("plain")
        assertThat(DotenvTools.quote("with space")).isEqualTo("'with space'")
    }
}
