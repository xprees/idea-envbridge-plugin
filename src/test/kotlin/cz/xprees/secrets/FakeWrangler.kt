package cz.xprees.secrets

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/**
 * A stand-in for the Wrangler CLI's auth commands: a POSIX shell script answering `wrangler auth token --json`, `wrangler login`
 * and `wrangler logout` like Wrangler 4.57+ does, from state files in [dir], and logging each call (`ARGS …`, then `ENV …`: the
 * credential variables Wrangler would prefer over its login, metrics, the output-file variable and the working directory).
 *
 * - [loggedIn]: `auth token` prints `{"type": "oauth", "token": <token>}` (pretty, as Wrangler does), else fails with Wrangler's
 *   "Not logged in" error; `login` logs in (unless [loginFails]), `logout` logs out.
 * - [mode]: `malformed` (not JSON), `big` (more than 64 KiB), `apitoken` (type api_token), `badtoken` (a token with spaces),
 *   `banner` (a line of text before the JSON).
 */
class FakeWrangler(val dir: Path) {
    val executable: Path = dir.resolve("wrangler")
    val log: Path = dir.resolve("log")

    var token: String
        get() = Files.readString(dir.resolve("token")).trim()
        set(value) {
            Files.writeString(dir.resolve("token"), value)
        }

    var loggedIn: Boolean
        get() = Files.exists(dir.resolve("logged-in"))
        set(value) = flag("logged-in", value)

    var loginFails: Boolean
        get() = Files.exists(dir.resolve("login-fails"))
        set(value) = flag("login-fails", value)

    var mode: String?
        get() = dir.resolve("mode").takeIf { Files.exists(it) }?.let { Files.readString(it).trim() }
        set(value) {
            if (value == null) Files.deleteIfExists(dir.resolve("mode")) else Files.writeString(dir.resolve("mode"), value)
        }

    init {
        Files.createDirectories(dir)
        Files.writeString(executable, SCRIPT)
        Files.setPosixFilePermissions(executable, PosixFilePermissions.fromString("rwx------"))
        token = TOKEN
        loggedIn = true
    }

    private fun flag(name: String, on: Boolean) {
        if (on) Files.writeString(dir.resolve(name), "") else Files.deleteIfExists(dir.resolve(name))
    }

    fun calls(): List<String> = if (Files.exists(log)) Files.readAllLines(log) else emptyList()

    fun args(): List<String> = calls().filter { it.startsWith("ARGS ") }.map { it.removePrefix("ARGS ") }

    fun envs(): List<String> = calls().filter { it.startsWith("ENV ") }

    fun tokenCalls(): Int = args().count { it == "auth token --json" }

    companion object {
        const val TOKEN = "cfoat_firstAccessToken0123456789abcdef"
        const val NEXT_TOKEN = "cfoat_secondAccessToken9876543210fedcba"

        private val SCRIPT = """
            #!/bin/sh
            F="${'$'}(dirname "${'$'}0")"
            echo "ARGS ${'$'}*" >> "${'$'}F/log"
            echo "ENV api=${'$'}{CLOUDFLARE_API_TOKEN-unset} cf=${'$'}{CF_API_TOKEN-unset} key=${'$'}{CLOUDFLARE_API_KEY-unset} metrics=${'$'}{WRANGLER_SEND_METRICS-unset} out=${'$'}{WRANGLER_OUTPUT_FILE_PATH-unset} pwd=${'$'}(pwd)" >> "${'$'}F/log"
            MODE=""
            if [ -f "${'$'}F/mode" ]; then MODE="${'$'}(cat "${'$'}F/mode")"; fi
            case "${'$'}*" in
              "auth token --json")
                if [ ! -f "${'$'}F/logged-in" ]; then
                  echo "" >&2
                  echo "✘ [ERROR] Not logged in. Please run \`wrangler login\` to authenticate." >&2
                  exit 1
                fi
                T="${'$'}(cat "${'$'}F/token")"
                case "${'$'}MODE" in
                  malformed) echo "token: ${'$'}T"; exit 0 ;;
                  big) printf '{"type": "oauth", "token": "'; head -c 70000 /dev/zero | tr '\0' 'a'; printf '"}\n'; exit 0 ;;
                  apitoken) printf '{\n    "type": "api_token",\n    "token": "%s"\n}\n' "${'$'}T"; exit 0 ;;
                  badtoken) printf '{\n    "type": "oauth",\n    "token": "%s with spaces"\n}\n' "${'$'}T"; exit 0 ;;
                  banner) echo " ⛅️ wrangler 4.171.0" ;;
                esac
                printf '{\n    "type": "oauth",\n    "token": "%s"\n}\n' "${'$'}T"
                ;;
              "login")
                if [ -f "${'$'}F/login-fails" ]; then
                  echo "✘ [ERROR] Timed out waiting for authorization code, please try again. (old cfoat_leakedOldToken123)" >&2
                  exit 1
                fi
                echo "Attempting to login via OAuth..."
                touch "${'$'}F/logged-in"
                echo "Successfully logged in."
                ;;
              "logout")
                rm -f "${'$'}F/logged-in"
                echo "Successfully logged out."
                ;;
              *)
                echo "✘ [ERROR] Unknown arguments: ${'$'}*" >&2
                exit 1
                ;;
            esac
        """.trimIndent() + "\n"
    }
}
