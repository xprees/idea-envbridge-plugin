package cz.xprees.secrets

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/**
 * A stand-in for the Bitwarden CLI: a POSIX shell script that answers the commands [cz.xprees.secrets.bitwarden.BitwardenCli]
 * runs from fixture files in [dir], and logs each call: its arguments (`ARGS …`), then which variables it got (`ENV …`: the data
 * directory, whether `BW_SESSION` was set and to what, whether `BW_NOINTERACTION` was, the value of the `--passwordenv`
 * variable, the API key variables and any other `BW_*` variable). Sessions are `sess-1`; the master password is
 * [password]; with [twoFactorCode] set, `bw login` wants `--method 0 --code <it>`. With [upgradeKdf], the next login or unlock
 * prints "undefined", as the real bw does after raising the account's KDF (which ends its own session).
 */
class FakeBw(val dir: Path) {
    val password = "correct horse"
    val session = "sess-1"
    val clientId = "user.1111"
    val clientSecret = "api-secret"
    var twoFactorCode: String? = null
        set(value) {
            field = value
            if (value == null) Files.deleteIfExists(dir.resolve("2fa")) else Files.writeString(dir.resolve("2fa"), value)
        }

    var upgradeKdf: Boolean
        get() = Files.exists(dir.resolve("upgrade"))
        set(value) {
            if (value) Files.writeString(dir.resolve("upgrade"), "") else Files.deleteIfExists(dir.resolve("upgrade"))
        }

    val executable: Path = dir.resolve("bw")
    val log: Path = dir.resolve("log")

    init {
        Files.createDirectories(dir)
        Files.writeString(executable, SCRIPT)
        Files.setPosixFilePermissions(executable, PosixFilePermissions.fromString("rwx------"))
        Files.writeString(dir.resolve("password"), password)
        Files.writeString(dir.resolve("folders.json"), """[{"object":"folder","id":"f-work","name":"Work"},{"object":"folder","id":"","name":"No Folder"}]""")
        Files.writeString(dir.resolve("collections.json"), """[{"object":"collection","id":"c-eng","organizationId":"o-1","name":"Engineering"}]""")
        Files.writeString(dir.resolve("organizations.json"), """[{"object":"organization","id":"o-1","name":"Acme"}]""")
        val database = """{"object":"item","id":"i-db","organizationId":null,"folderId":"f-work","type":1,"name":"Database","notes":"rotated",""" +
            """"favorite":false,"reprompt":0,"collectionIds":[],"passwordHistory":[],"attachments":[],"revisionDate":"2026-01-01T00:00:00.000Z",""" +
            """"login":{"username":"admin","password":"db-pass","totp":null,"uris":[{"uri":"https://db.example.com","match":null}]},""" +
            """"fields":[{"name":"API_KEY","value":"k-123","type":1,"linkedId":null},{"name":"user","value":null,"type":3,"linkedId":100}]}"""
        val shared = """{"object":"item","id":"i-shared","organizationId":"o-1","folderId":null,"type":1,"name":"Shared DB","notes":null,""" +
            """"collectionIds":["c-eng"],"login":{"username":null,"password":"org-pass","uris":[]},"fields":[{"name":"TOKEN","value":"org-token","type":1}]}"""
        val trashed = """{"object":"item","id":"i-old","folderId":null,"type":1,"name":"Old","deletedDate":"2026-01-02T00:00:00.000Z","login":{"password":"x"}}"""
        Files.writeString(dir.resolve("items.json"), "[$database,$shared,$trashed]")
        Files.writeString(dir.resolve("item-i-db.json"), database)
        Files.writeString(dir.resolve("item-i-shared.json"), shared)
    }

    fun calls(): List<String> = if (Files.exists(log)) Files.readAllLines(log) else emptyList()

    fun args(): List<String> = calls().filter { it.startsWith("ARGS ") }.map { it.removePrefix("ARGS ") }

    fun envs(): List<String> = calls().filter { it.startsWith("ENV ") }

    /** What the last `bw edit item` / `bw create item` read from stdin, decoded. */
    fun written(name: String): String = Files.readString(dir.resolve(name))

    companion object {
        private val SCRIPT = """
            #!/bin/sh
            F="${'$'}(dirname "${'$'}0")"
            echo "ARGS ${'$'}*" >> "${'$'}F/log"
            PWVAR=""
            prev=""
            for a in "${'$'}@"; do
              if [ "${'$'}prev" = "--passwordenv" ]; then PWVAR="${'$'}a"; fi
              prev="${'$'}a"
            done
            PW=""
            if [ -n "${'$'}PWVAR" ]; then PW="${'$'}(printenv "${'$'}PWVAR")"; fi
            OTHER="${'$'}(env | grep '^BW_' | cut -d= -f1 | grep -v -e '^BW_SESSION${'$'}' -e '^BW_NOINTERACTION${'$'}' -e '^BW_CLIENTID${'$'}' -e '^BW_CLIENTSECRET${'$'}' | tr '\n' ',')"
            echo "ENV dir=${'$'}BITWARDENCLI_APPDATA_DIR session=${'$'}{BW_SESSION-unset} nointeraction=${'$'}{BW_NOINTERACTION-unset} pwvar=${'$'}PWVAR pw=${'$'}PW clientid=${'$'}{BW_CLIENTID-unset} clientsecret=${'$'}{BW_CLIENTSECRET-unset} other=${'$'}OTHER" >> "${'$'}F/log"
            EXPECTED="${'$'}(cat "${'$'}F/password")"
            needs_session() {
              if [ "${'$'}BW_SESSION" != "sess-1" ]; then echo "Vault is locked." >&2; exit 1; fi
            }
            case "${'$'}1" in
              logout) echo "You have logged out." ;;
              config) echo "Saved setting \`config\`." ;;
              login)
                if [ "${'$'}2" = "--apikey" ]; then
                  if [ "${'$'}BW_CLIENTID" = "user.1111" ] && [ "${'$'}BW_CLIENTSECRET" = "api-secret" ]; then echo "You are logged in!"; exit 0; fi
                  echo "client_id or client_secret is incorrect. Try again." >&2; exit 1
                fi
                if [ "${'$'}2" = "--sso" ]; then echo "You are logged in!"; exit 0; fi
                if [ "${'$'}PW" != "${'$'}EXPECTED" ]; then echo "Username or password is incorrect. Try again." >&2; exit 1; fi
                if [ -f "${'$'}F/2fa" ]; then
                  case " ${'$'}* " in
                    *" --code ${'$'}(cat "${'$'}F/2fa") "*) ;;
                    *" --code "*) echo "Invalid code" >&2; exit 1 ;;
                    *) echo "Code is required." >&2; exit 1 ;;
                  esac
                fi
                if [ -f "${'$'}F/upgrade" ]; then rm "${'$'}F/upgrade"; printf 'undefined'; exit 0; fi
                printf 'sess-1' ;;
              unlock)
                if [ "${'$'}PW" != "${'$'}EXPECTED" ]; then echo "Invalid master password." >&2; exit 1; fi
                if [ -f "${'$'}F/upgrade" ]; then rm "${'$'}F/upgrade"; printf 'undefined'; exit 0; fi
                printf 'sess-1' ;;
              status)
                if [ "${'$'}BW_SESSION" = "sess-1" ]; then echo '{"serverUrl":"https://vault.example.com","userEmail":"alice@example.com","status":"unlocked"}';
                else echo '{"serverUrl":"https://vault.example.com","userEmail":"alice@example.com","status":"locked"}'; fi ;;
              sync) needs_session; echo "Syncing complete." ;;
              list) needs_session; cat "${'$'}F/${'$'}2.json" ;;
              get) needs_session; if [ -f "${'$'}F/item-${'$'}3.json" ]; then cat "${'$'}F/item-${'$'}3.json"; else echo "Not found." >&2; exit 1; fi ;;
              edit) needs_session; base64 -d > "${'$'}F/edited-${'$'}3.json"; if [ -f "${'$'}F/conflict" ]; then echo "The cipher you are updating is out of date. Please save your work, sync your vault, and try again." >&2; exit 1; fi; cat "${'$'}F/edited-${'$'}3.json" ;;
              create) needs_session; base64 -d > "${'$'}F/created.json"; echo '{"object":"item","id":"i-new"}' ;;
              *) echo "unknown command ${'$'}1" >&2; exit 1 ;;
            esac
        """.trimIndent() + "\n"
    }
}
