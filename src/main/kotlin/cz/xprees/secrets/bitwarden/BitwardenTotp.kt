package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * The current one-time code of a Bitwarden item's TOTP seed (RFC 6238), computed the way Bitwarden's clients do
 * (`bitwarden-vault/src/totp.rs`): the seed is a base32 secret (other characters are ignored, case doesn't matter), an
 * `otpauth://totp/…?secret=…[&digits=&period=&algorithm=]` URI, or a `steam://<secret>` URI (5 characters from Steam's
 * alphabet). The seed itself is never logged or shown.
 */
object BitwardenTotp {
    private const val BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private const val STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY"

    private data class Params(val secret: ByteArray, val digits: Int, val period: Int, val algorithm: String, val steam: Boolean = false)

    /** The code for [seed] at [epochMillis]. */
    fun code(seed: String, epochMillis: Long = System.currentTimeMillis()): String {
        val p = parse(seed.trim())
        if (p.secret.isEmpty()) throw SecretProviderException(Kind.CONFIGURATION, "The item's TOTP seed has no secret")
        val counter = (epochMillis / 1000) / p.period
        val message = ByteArray(8) { i -> (counter ushr (8 * (7 - i))).toByte() }
        val hash = BitwardenCrypto.hmac(p.secret, message, p.algorithm)
        val offset = hash.last().toInt() and 15
        val binary = ((hash[offset].toInt() and 0x7f) shl 24) or
            ((hash[offset + 1].toInt() and 0xff) shl 16) or
            ((hash[offset + 2].toInt() and 0xff) shl 8) or
            (hash[offset + 3].toInt() and 0xff)
        if (p.steam) {
            var full = binary
            return buildString {
                repeat(p.digits) {
                    append(STEAM_CHARS[full % STEAM_CHARS.length])
                    full /= STEAM_CHARS.length
                }
            }
        }
        var modulus = 1L
        repeat(p.digits) { modulus *= 10 }
        return (binary.toLong() % modulus).toString().padStart(p.digits, '0')
    }

    private fun parse(seed: String): Params {
        val lower = seed.lowercase()
        return when {
            lower.startsWith("otpauth://") -> {
                val uri = runCatching { URI(seed) }.getOrNull() ?: throw SecretProviderException(Kind.CONFIGURATION, "The item's TOTP URI is malformed")
                if (!uri.host.equals("totp", ignoreCase = true)) {
                    throw SecretProviderException(Kind.CONFIGURATION, "The item's OTP URI is not a TOTP URI (otpauth://totp/…)")
                }
                val query = uri.rawQuery.orEmpty().split('&').filter { it.contains('=') }.associate {
                    URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8).lowercase() to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8)
                }
                val secret = query["secret"] ?: throw SecretProviderException(Kind.CONFIGURATION, "The item's TOTP URI has no secret")
                Params(
                    secret = base32(secret),
                    digits = query["digits"]?.toIntOrNull()?.coerceIn(1, 10) ?: 6,
                    period = query["period"]?.toIntOrNull()?.coerceAtLeast(1) ?: 30,
                    algorithm = when (query["algorithm"]?.lowercase()) {
                        "sha256" -> "HmacSHA256"
                        "sha512" -> "HmacSHA512"
                        else -> "HmacSHA1"
                    },
                )
            }
            lower.startsWith("steam://") -> Params(base32(seed.substring("steam://".length)), 5, 30, "HmacSHA1", steam = true)
            else -> Params(base32(seed), 6, 30, "HmacSHA1")
        }
    }

    /** Bitwarden's lenient base32: characters outside the alphabet are dropped, a trailing partial byte is ignored. */
    fun base32(text: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (c in text.uppercase()) {
            val value = BASE32.indexOf(c)
            if (value < 0) continue
            buffer = ((buffer shl 5) or value) and 0xffff
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xff)
                bits -= 8
            }
        }
        return out.toByteArray()
    }
}
