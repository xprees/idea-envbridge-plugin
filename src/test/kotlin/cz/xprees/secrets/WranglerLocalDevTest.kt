package cz.xprees.secrets

import cz.xprees.secrets.cloudflare.wrangler.GitIgnore
import cz.xprees.secrets.cloudflare.wrangler.LocalSecretsStoreSeed
import cz.xprees.secrets.cloudflare.wrangler.WranglerLaunch
import cz.xprees.secrets.cloudflare.wrangler.WranglerLocalDev
import cz.xprees.secrets.core.resolve.DotEnv
import cz.xprees.secrets.run.DotenvTools
import cz.xprees.secrets.run.DotenvTools.Command
import cz.xprees.secrets.run.DotenvTools.Tool
import org.assertj.core.api.Assertions.assertThat
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/** The pure rules of the Wrangler local dev bridge: detection, quoting, merging, `.gitignore`, the launch adjustment, seeding. */
class WranglerLocalDevTest {
    private fun detect(command: String, env: Map<String, String> = emptyMap()) = DotenvTools.detect(Command(command), env)

    @Test
    fun `wrangler dev is detected with its environment and config`() {
        assertThat(detect("wrangler dev")).isEqualTo(DotenvTools.Detected(Tool.WRANGLER, null, listOf(".env", ".env.local")))
        assertThat(detect("npx wrangler dev --env staging")?.files).containsExactly(".env", ".env.local", ".env.staging", ".env.staging.local")
        assertThat(detect("pnpm wrangler dev -e qa")?.mode).isEqualTo("qa")
        assertThat(detect("wrangler dev", mapOf("CLOUDFLARE_ENV" to "preview"))?.mode).isEqualTo("preview")
        assertThat(detect("wrangler dev -c workers/api.toml")?.config).isEqualTo("workers/api.toml")
        assertThat(detect("wrangler dev --config=api.jsonc")?.config).isEqualTo("api.jsonc")
        assertThat(detect("wrangler pages dev ./dist")?.tool).isEqualTo(Tool.WRANGLER)
        // Other commands don't run the local dev server
        assertThat(detect("wrangler deploy")).isNull()
        assertThat(detect("wrangler types")).isNull()
        // A mode that isn't a file name part reads only the generic files
        assertThat(detect("wrangler dev --env ../x")?.files).containsExactly(".env", ".env.local")
    }

    @Test
    fun `values are quoted so dotenv reads them back exactly`() {
        assertThat(WranglerLocalDev.quote("sk_live_123")).isEqualTo("sk_live_123")
        assertThat(WranglerLocalDev.quote("postgres://u:p@db:5432/x")).isEqualTo("postgres://u:p@db:5432/x")
        assertThat(WranglerLocalDev.quote("has space #hash")).isEqualTo("'has space #hash'")
        assertThat(WranglerLocalDev.quote("")).isEqualTo("''")
        assertThat(WranglerLocalDev.quote("line1\nline2")).isEqualTo("'line1\nline2'")
        assertThat(WranglerLocalDev.quote("it's")).isEqualTo("`it's`")
        assertThat(WranglerLocalDev.quote("it's `x`")).isEqualTo("\"it's `x`\"")
        // Every quote kind, or an escape dotenv would expand inside double quotes, or a carriage return: no exact form
        assertThat(WranglerLocalDev.quote("'`\"")).isNull()
        assertThat(WranglerLocalDev.quote("it's `x` \\n")).isNull()
        assertThat(WranglerLocalDev.quote("a\rb")).isNull()
        // EnvBridge's own parser reads the single-quoted form back too
        assertThat(DotEnv.parse("K=" + WranglerLocalDev.quote("has space #hash") + "\n")).containsEntry("K", "has space #hash")
    }

    @Test
    fun `merging replaces assignments in place and appends new names`() {
        val before = "# local\nexport A=1\nB='multi\nline'\nC=3\n"
        val merged = WranglerLocalDev.merge(before, linkedMapOf("B" to "new", "D" to "4"))
        assertThat(merged).isEqualTo("# local\nexport A=1\nB=new\nC=3\nD=4\n")
        assertThat(WranglerLocalDev.merge("", mapOf("X" to "1"))).isEqualTo("X=1\n")
        assertThat(WranglerLocalDev.merge("A=1", emptyMap())).isEqualTo("A=1")
    }

    @Test
    fun `gitignore patterns`() {
        val lines = listOf("# comment", ".dev.vars*", "!.dev.vars.example", "/.wrangler/", "build/")
        assertThat(GitIgnore.matches(lines, ".dev.vars")).isTrue()
        assertThat(GitIgnore.matches(lines, "workers/api/.dev.vars.staging")).isTrue()
        assertThat(GitIgnore.matches(lines, ".dev.vars.example")).isFalse()
        assertThat(GitIgnore.matches(lines, ".wrangler/state/v3/x")).isTrue()
        assertThat(GitIgnore.matches(lines, "sub/.wrangler/state")).isNull()
        assertThat(GitIgnore.matches(lines, "app/build/out.js")).isTrue()
        assertThat(GitIgnore.matches(lines, "build")).isNull()
        assertThat(GitIgnore.matches(listOf("**/.env*"), "a/b/.env.local")).isTrue()

        val repo = Files.createTempDirectory("repo")
        Files.createDirectory(repo.resolve(".git"))
        val worker = Files.createDirectories(repo.resolve("workers/api"))
        assertThat(GitIgnore.isIgnored(worker.resolve(".dev.vars"), null)).isFalse()
        assertThat(GitIgnore.ignoreFileFor(worker.resolve(".dev.vars"), null)).isEqualTo(repo.resolve(".gitignore"))
        Files.writeString(repo.resolve(".gitignore"), ".dev.vars*\n")
        assertThat(GitIgnore.isIgnored(worker.resolve(".dev.vars"), null)).isTrue()
        Files.writeString(worker.resolve(".gitignore"), "!.dev.vars\n")
        assertThat(GitIgnore.isIgnored(worker.resolve(".dev.vars"), null)).isFalse()
    }

    @Test
    fun `private files are written owner-only`() {
        val dir = Files.createTempDirectory("private")
        val file = dir.resolve(".dev.vars")
        Files.writeString(file, "OLD=1\n")
        WranglerLocalDev.writePrivate(file, "NEW=2\n")
        assertThat(Files.readString(file)).isEqualTo("NEW=2\n")
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------")
        }
        // No temporary file left behind
        Files.list(dir).use { files -> assertThat(files.map { it.fileName.toString() }.toList()).containsExactly(".dev.vars") }
    }

    private fun target(declaresSecrets: Boolean = false, devVars: Path? = null) =
        WranglerLaunch.Target(Path.of("wrangler.toml"), null, declaresSecrets, devVars, Tool.WRANGLER)

    @Test
    fun `the launch passes values through the process environment`() {
        val env = mapOf("API_KEY" to "dev-key", "PLAIN" to "1")
        val injected = setOf("API_KEY")
        // No secrets declared: Wrangler must be told to take the process environment
        val added = WranglerLaunch.adjust(target(), env, injected, parent = emptyMap())
        assertThat(added.environment).containsEntry("CLOUDFLARE_INCLUDE_PROCESS_ENV", "true").containsEntry("API_KEY", "dev-key")
        assertThat(added.warnings).isEmpty()
        assertThat(added.note).contains("CLOUDFLARE_INCLUDE_PROCESS_ENV=true").doesNotContain("dev-key")
        assertThat(added.toString()).doesNotContain("dev-key")
        // secrets declared: Wrangler reads the required names from the process already
        assertThat(WranglerLaunch.adjust(target(declaresSecrets = true), env, injected, emptyMap()).environment).isEqualTo(env)
        // The user's own setting stands; false is warned about
        assertThat(WranglerLaunch.adjust(target(), env + ("CLOUDFLARE_INCLUDE_PROCESS_ENV" to "false"), injected, emptyMap()).warnings.single())
            .contains("API_KEY").doesNotContain("dev-key")
        assertThat(WranglerLaunch.adjust(target(), env, injected, mapOf("CLOUDFLARE_INCLUDE_PROCESS_ENV" to "true")).environment).isEqualTo(env)
        assertThat(WranglerLaunch.adjust(target(), env + ("CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV" to "false"), injected, emptyMap()).warnings).hasSize(1)
        // A .dev.vars file shuts the process environment out: said, not worked around
        val withDevVars = WranglerLaunch.adjust(target(devVars = Path.of(".dev.vars")), env, injected, emptyMap())
        assertThat(withDevVars.environment).isEqualTo(env)
        assertThat(withDevVars.warnings.single()).contains(".dev.vars", "API_KEY").doesNotContain("dev-key")
        // Nothing from secret managers, or no local Worker: nothing changes
        assertThat(WranglerLaunch.adjust(target(), env, emptySet(), emptyMap()).environment).isEqualTo(env)
        assertThat(WranglerLaunch.adjust(null, env, injected, emptyMap()).environment).isEqualTo(env)
    }

    @Test
    fun `seeding commands carry names only`() {
        val row = LocalSecretsStoreSeed.Row("DB", "8f7a1cdced6342c18d223ece462fd88d", "DB_PASSWORD", selected = true)
        val command = LocalSecretsStoreSeed.command(Path.of("/p/node_modules/.bin/wrangler"), Path.of("/p/wrangler.toml"), row)
        assertThat(command).containsExactly(
            "/p/node_modules/.bin/wrangler", "secrets-store", "secret", "create", "8f7a1cdced6342c18d223ece462fd88d",
            "--name=DB_PASSWORD", "--scopes=workers", "--config=wrangler.toml",
        )
        assertThat(command).doesNotContain("--remote")
        assertThat(LocalSecretsStoreSeed.valueProblem(cz.xprees.secrets.core.model.SecretValue("ok"))).isNull()
        assertThat(LocalSecretsStoreSeed.valueProblem(cz.xprees.secrets.core.model.SecretValue("trailing "))).isNotNull()
        assertThat(LocalSecretsStoreSeed.valueProblem(cz.xprees.secrets.core.model.SecretValue(""))).isNotNull()
    }
}
