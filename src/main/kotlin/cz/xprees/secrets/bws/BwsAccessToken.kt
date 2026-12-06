package cz.xprees.secrets.bws

import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * A Bitwarden Secrets Manager access token of a machine account, `0.<access token ID>.<client secret>:<encryption key>`, read
 * as the SDK reads it (`bitwarden-core` `AccessToken::from_str`): version `0`, the ID a UUID, the encryption key 16 bytes of
 * base64 (padding optional). The ID and secret sign in (OAuth client credentials); [key] is derived from the encryption key
 * ([shareableKey], name `accesstoken`, info `sm-access-token`) and decrypts the organization's key the identity server sends
 * with the token. `toString` shows only the ID; nothing here is ever logged.
 */
class BwsAccessToken private constructor(val id: String, val clientSecret: String, val key: SymmetricKey) {
    override fun toString(): String = "BwsAccessToken(id=$id)"

    companion object {
        /**
         * What is wrong with [text] as an access token, in words that never repeat it, or null when it is well-formed (for the
         * connection dialog).
         */
        fun problem(text: String): String? = runCatching { parse(text).key.wipe() }.exceptionOrNull()?.message

        /** Parses [text]. @throws SecretProviderException CONFIGURATION saying what is wrong (never the token itself) */
        fun parse(text: String): BwsAccessToken {
            fun invalid(why: String): Nothing = throw SecretProviderException(
                Kind.CONFIGURATION,
                "The access token $why; copy it again from the machine account (it looks like 0.<id>.<secret>:<key>)",
            )
            val trimmed = text.trim()
            val first = trimmed.substringBefore(':', "")
            val encoded = trimmed.substringAfter(':', "")
            if (first.isEmpty() || encoded.isEmpty()) invalid("has no encryption key")
            val parts = first.split('.')
            if (parts.size != 3) invalid("has the wrong number of parts")
            if (parts[0] != "0") invalid("has an unknown version")
            val id = runCatching { UUID.fromString(parts[1]).toString() }.getOrNull()?.takeIf { it.equals(parts[1], ignoreCase = true) }
                ?: invalid("has an invalid identifier")
            if (parts[2].isEmpty()) invalid("has no client secret")
            val secret = runCatching { java.util.Base64.getDecoder().decode(encoded.trimEnd('=').let { it.padEnd((it.length + 3) / 4 * 4, '=') }) }.getOrNull()
                ?: invalid("has an encryption key that isn't base64")
            try {
                if (secret.size != 16) invalid("has an encryption key of the wrong length")
                return BwsAccessToken(id, parts[2], shareableKey(secret, "accesstoken", "sm-access-token"))
            } finally {
                BitwardenCrypto.wipe(secret)
            }
        }

        /**
         * Bitwarden's `derive_shareable_key` (`bitwarden-crypto`): HMAC-SHA256 keyed with `bitwarden-<name>` over the 16-byte
         * [secret] gives the PRK, and one HKDF-Expand of 64 bytes with [info] gives the encryption key (first 32 bytes) and the
         * MAC key (last 32).
         */
        fun shareableKey(secret: ByteArray, name: String, info: String?): SymmetricKey {
            val prk = BitwardenCrypto.hmac("bitwarden-$name".toByteArray(StandardCharsets.UTF_8), secret)
            val okm = BitwardenCrypto.hkdfExpand(prk, info.orEmpty(), 64)
            return try {
                SymmetricKey(okm.copyOfRange(0, 32), okm.copyOfRange(32, 64))
            } finally {
                BitwardenCrypto.wipe(prk, okm)
            }
        }
    }
}
