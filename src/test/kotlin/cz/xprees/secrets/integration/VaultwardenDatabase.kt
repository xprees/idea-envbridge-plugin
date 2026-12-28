package cz.xprees.secrets.integration

import java.util.concurrent.TimeUnit

/**
 * The database behind the test Vaultwarden servers (`scripts/integration/start.sh` keeps it in the `envbridge-it-postgres`
 * container). Since 1.38 Vaultwarden registers no account below 600,000 PBKDF2 rounds, so accounts with weaker password hashing
 * only exist where an older server made them. The tests make one by registering it with keys derived at the lower count, then
 * storing that count here.
 */
object VaultwardenDatabase {
    /** What a server accepts at sign-up: Vaultwarden's fixed minimum for PBKDF2. */
    const val MINIMUM_ITERATIONS = 600_000

    /** The database of the server at http://, and of the one at https:// (for the Bitwarden CLI). */
    const val HTTP = "vaultwarden"
    const val HTTPS = "vaultwarden_tls"

    fun setKdfIterations(database: String, email: String, iterations: Int) {
        require(email.matches(Regex("[a-z0-9-]+@example\\.com"))) { "not a test account: $email" }
        val process = ProcessBuilder(
            "docker", "exec", "envbridge-it-postgres", "psql", "-U", "infisical", "-d", database, "-v", "ON_ERROR_STOP=1", "-c",
            "UPDATE users SET client_kdf_iter = $iterations WHERE email = '$email'",
        ).redirectErrorStream(true).start()
        process.outputStream.close()
        val output = process.inputStream.bufferedReader().readText().trim()
        check(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0 && output == "UPDATE 1") {
            "The account's KDF rounds could not be changed in $database: $output"
        }
    }
}
