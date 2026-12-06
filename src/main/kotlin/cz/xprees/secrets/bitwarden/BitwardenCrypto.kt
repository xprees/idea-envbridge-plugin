package cz.xprees.secrets.bitwarden

import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * A Bitwarden symmetric key: 32 bytes for AES-256-CBC ([enc]) and 32 for HMAC-SHA256 ([mac]); the user key, an
 * organization key and an item key are all of this kind. [toString] never shows the bytes. [wipe] zeroes them.
 */
class SymmetricKey(val enc: ByteArray, val mac: ByteArray) {
    init {
        require(enc.size == 32 && mac.size == 32) { "A Bitwarden key has 32 + 32 bytes" }
    }

    /** enc ‖ mac, as Bitwarden stores keys (64 bytes). */
    fun bytes(): ByteArray = enc + mac

    fun wipe() {
        enc.fill(0)
        mac.fill(0)
    }

    override fun toString(): String = "SymmetricKey(••••••)"

    companion object {
        /** A key from its 64 bytes (enc ‖ mac); anything else is refused (a 32-byte AES-CBC-only key has no MAC). */
        fun of(bytes: ByteArray): SymmetricKey {
            if (bytes.size != 64) {
                throw SecretProviderException(Kind.SERVER, "Bitwarden sent a key of ${bytes.size} bytes; EnvBridge reads 64-byte (AES-256 + HMAC) keys only")
            }
            return SymmetricKey(bytes.copyOfRange(0, 32), bytes.copyOfRange(32, 64))
        }

        fun generate(): SymmetricKey = of(ByteArray(64).also(BitwardenCrypto.random::nextBytes))
    }
}

/**
 * Bitwarden's client-side cryptography, as its clients and SDK (`bitwarden-crypto`) do it:
 *
 * - **Master key**: PBKDF2-HMAC-SHA256(password, salt = email trimmed and lowercased, iterations, 32 bytes), or Argon2id with
 *   salt = SHA-256(email trimmed and lowercased), iterations, memory in MiB and parallelism, 32 bytes.
 * - **Master password hash** (what the server checks): base64(PBKDF2-HMAC-SHA256(masterKey, password, 1 iteration)).
 * - **Stretched master key**: HKDF-Expand-SHA256(masterKey, "enc", 32) ‖ HKDF-Expand-SHA256(masterKey, "mac", 32); it decrypts
 *   the user key.
 * - **EncString type 2**: `2.<b64 iv>|<b64 ciphertext>|<b64 mac>`, AES-256-CBC with PKCS#7 padding and
 *   HMAC-SHA256(macKey, iv ‖ ciphertext). The MAC is checked (constant-time) before anything is decrypted. Writes always use
 *   type 2.
 * - **EncString types 3 and 4**: `3.<b64>` / `4.<b64>`, RSA-2048-OAEP with SHA-256 / SHA-1 under the user's private key
 *   (organization keys are type 4).
 *
 * Type 0 (AES-CBC without a MAC), the HMAC'd RSA types 5 and 6, COSE (type 7, Bitwarden's newer account encryption) and
 * anything else are refused with a message: none is accepted silently.
 */
object BitwardenCrypto {
    internal val random = SecureRandom()

    enum class KdfType(val id: Int) { PBKDF2(0), ARGON2ID(1) }

    /** KDF settings as the server reports them (prelogin, token response). [memory] is in MiB. */
    data class Kdf(val type: KdfType, val iterations: Int, val memory: Int? = null, val parallelism: Int? = null) {
        /**
         * PBKDF2 below Bitwarden's current default of [RECOMMENDED_PBKDF2_ITERATIONS]: what the official clients (the CLI on
         * login) upgrade, and what EnvBridge offers to upgrade.
         */
        val isWeak: Boolean get() = type == KdfType.PBKDF2 && iterations < RECOMMENDED_PBKDF2_ITERATIONS

        /** Refuses settings below what Bitwarden's clients accept at login (a server must not weaken the derivation). */
        fun validate(): Kdf {
            when (type) {
                KdfType.PBKDF2 -> if (iterations !in 5_000..2_000_000) invalid("PBKDF2 with $iterations iterations")
                KdfType.ARGON2ID -> {
                    val m = memory ?: invalid("Argon2id without a memory setting")
                    val p = parallelism ?: invalid("Argon2id without a parallelism setting")
                    if (iterations !in 2..10 || m !in 16..1024 || p !in 1..16) invalid("Argon2id with $iterations iterations, $m MiB, parallelism $p")
                }
            }
            return this
        }

        private fun invalid(what: String): Nothing =
            throw SecretProviderException(Kind.SERVER, "The server asks for unsupported or too weak key derivation settings ($what)")

        companion object {
            /** Bitwarden's default PBKDF2 iterations since 2023, and the minimum its clients upgrade weaker accounts to. */
            const val RECOMMENDED_PBKDF2_ITERATIONS = 600_000

            fun of(type: Int, iterations: Int, memory: Int?, parallelism: Int?): Kdf = when (type) {
                0 -> Kdf(KdfType.PBKDF2, iterations)
                1 -> Kdf(KdfType.ARGON2ID, iterations, memory, parallelism)
                else -> throw SecretProviderException(Kind.SERVER, "The server uses an unknown key derivation function ($type)")
            }.validate()
        }
    }

    // ---- Master key ---------------------------------------------------------------------------------------------------

    /** The master key from [password] (not changed; the caller zeroes it) and [email]. */
    fun masterKey(password: CharArray, email: String, kdf: Kdf): ByteArray {
        val secret = utf8(password)
        try {
            val salt = email.trim().lowercase().toByteArray(StandardCharsets.UTF_8)
            return when (kdf.type) {
                KdfType.PBKDF2 -> pbkdf2Sha256(secret, salt, kdf.iterations, 32)
                KdfType.ARGON2ID -> argon2id(secret, sha256(salt), kdf.iterations, kdf.memory!! * 1024, kdf.parallelism!!)
            }
        } finally {
            secret.fill(0)
        }
    }

    /** base64(PBKDF2-SHA256(masterKey, password, 1)): what the password grant sends as the password. */
    fun masterPasswordHash(masterKey: ByteArray, password: CharArray): String {
        val secret = utf8(password)
        try {
            return b64(pbkdf2Sha256(masterKey, secret, 1, 32))
        } finally {
            secret.fill(0)
        }
    }

    /** The stretched master key that decrypts the user key. */
    fun stretch(masterKey: ByteArray): SymmetricKey = SymmetricKey(hkdfExpand(masterKey, "enc", 32), hkdfExpand(masterKey, "mac", 32))

    /** Decrypts the user key ([protected], the profile's `Key`) with the master key. */
    fun decryptUserKey(protected: String, masterKey: ByteArray): SymmetricKey {
        val stretched = stretch(masterKey)
        try {
            val bytes = try {
                decrypt(protected, stretched)
            } catch (e: SecretProviderException) {
                // A MAC mismatch here means the master password (or the KDF salt, the email) is wrong
                if (e.message?.contains("MAC") == true) throw SecretProviderException(Kind.AUTH_REQUIRED, "The master password is wrong", e)
                throw e
            }
            try {
                return SymmetricKey.of(bytes)
            } finally {
                bytes.fill(0)
            }
        } finally {
            stretched.wipe()
        }
    }

    // ---- EncStrings ---------------------------------------------------------------------------------------------------

    /** Decrypts a type 2 EncString with [key] after checking its MAC. */
    fun decrypt(encString: String, key: SymmetricKey): ByteArray {
        val (type, parts) = parse(encString)
        if (type != 2) refuse(type)
        if (parts.size != 3) malformed()
        val iv = unb64(parts[0])
        val data = unb64(parts[1])
        val mac = unb64(parts[2])
        if (iv.size != 16 || mac.size != 32 || data.isEmpty() || data.size % 16 != 0) malformed()
        val expected = hmac(key.mac, iv + data)
        if (!MessageDigest.isEqual(expected, mac)) throw SecretProviderException(Kind.SERVER, "A Bitwarden value failed its integrity check (MAC); it was not decrypted")
        return try {
            Cipher.getInstance("AES/CBC/PKCS5Padding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key.enc, "AES"), IvParameterSpec(iv))
                doFinal(data)
            }
        } catch (e: java.security.GeneralSecurityException) {
            throw SecretProviderException(Kind.SERVER, "A Bitwarden value could not be decrypted", e)
        }
    }

    fun decryptString(encString: String, key: SymmetricKey): String = String(decrypt(encString, key), StandardCharsets.UTF_8)

    /** [encString] decrypted, or null when it is null or empty (Bitwarden leaves unset fields null). */
    fun decryptOrNull(encString: String?, key: SymmetricKey): String? = encString?.takeIf { it.isNotEmpty() }?.let { decryptString(it, key) }

    /** AES-256-CBC + HMAC-SHA256 (type 2) with a fresh random IV. */
    fun encrypt(plain: ByteArray, key: SymmetricKey): String {
        val iv = ByteArray(16).also(random::nextBytes)
        val data = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.enc, "AES"), IvParameterSpec(iv))
            doFinal(plain)
        }
        return "2." + b64(iv) + "|" + b64(data) + "|" + b64(hmac(key.mac, iv + data))
    }

    fun encryptString(plain: String, key: SymmetricKey): String = encrypt(plain.toByteArray(StandardCharsets.UTF_8), key)

    /** Decrypts an RSA-OAEP EncString (type 3: SHA-256, type 4: SHA-1) with a PKCS#8 private key. */
    fun rsaDecrypt(encString: String, privateKeyPkcs8: ByteArray): ByteArray {
        val (type, parts) = parse(encString)
        val digest = when (type) {
            3 -> "SHA-256"
            4 -> "SHA-1"
            else -> refuse(type)
        }
        if (parts.size != 1) malformed()
        return try {
            val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(privateKeyPkcs8))
            Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                init(Cipher.DECRYPT_MODE, key, oaep(digest))
                doFinal(unb64(parts[0]))
            }
        } catch (e: java.security.GeneralSecurityException) {
            throw SecretProviderException(Kind.SERVER, "A Bitwarden organization key could not be decrypted", e)
        }
    }

    /** RSA-OAEP-SHA1 (type 4) under a SubjectPublicKeyInfo (X.509) public key, as organization keys are shared. */
    fun rsaEncrypt(plain: ByteArray, publicKeySpki: ByteArray): String {
        val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(publicKeySpki))
        return "4." + b64(Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.ENCRYPT_MODE, key, oaep("SHA-1"))
            doFinal(plain)
        })
    }

    private fun oaep(digest: String) = OAEPParameterSpec(digest, "MGF1", if (digest == "SHA-1") MGF1ParameterSpec.SHA1 else MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

    /** The type and the `|`-separated parts of an EncString. */
    private fun parse(encString: String): Pair<Int, List<String>> {
        val dot = encString.indexOf('.')
        val type = encString.substring(0, dot.coerceAtLeast(0)).toIntOrNull()
        if (dot <= 0 || type == null) malformed()
        return type to encString.substring(dot + 1).split('|')
    }

    private fun refuse(type: Int): Nothing = throw SecretProviderException(
        Kind.SERVER,
        when (type) {
            0 -> "A Bitwarden value uses legacy encryption without integrity protection (type 0), which EnvBridge refuses; " +
                "sign in once with an official Bitwarden app to upgrade the account's encryption"
            1, 5, 6 -> "A Bitwarden value uses a deprecated encryption type ($type), which EnvBridge refuses"
            7 -> "A Bitwarden value uses Bitwarden's newer encryption (type 7, COSE), which EnvBridge doesn't support yet; use the Bitwarden CLI method"
            else -> "A Bitwarden value uses an unknown encryption type ($type)"
        },
    )

    private fun malformed(): Nothing = throw SecretProviderException(Kind.SERVER, "Bitwarden sent a malformed encrypted value")

    // ---- Primitives ---------------------------------------------------------------------------------------------------

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun hmac(key: ByteArray, data: ByteArray, algorithm: String = "HmacSHA256"): ByteArray =
        Mac.getInstance(algorithm).run {
            init(SecretKeySpec(key, algorithm))
            doFinal(data)
        }

    /** PBKDF2-HMAC-SHA256 over raw bytes (the JDK's PBEKeySpec takes chars, and the password hash uses a key as "password"). */
    fun pbkdf2Sha256(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        require(iterations >= 1 && length in 1..32)
        val mac = Mac.getInstance("HmacSHA256")
        // An empty HMAC key is valid, but SecretKeySpec refuses empty arrays: HMAC pads keys with zeros, so one zero byte is the same
        mac.init(SecretKeySpec(if (password.isEmpty()) ByteArray(1) else password, "HmacSHA256"))
        mac.update(salt)
        mac.update(byteArrayOf(0, 0, 0, 1))
        var u = mac.doFinal()
        val t = u.copyOf()
        for (i in 2..iterations) {
            u = mac.doFinal(u)
            for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
        }
        return t.copyOf(length)
    }

    /** HKDF-Expand (RFC 5869) with SHA-256; Bitwarden uses the master key directly as the PRK. */
    fun hkdfExpand(prk: ByteArray, info: String, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.update(previous)
            mac.update(info.toByteArray(StandardCharsets.UTF_8))
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val n = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, n)
            offset += n
            counter++
        }
        return out
    }

    /**
     * Argon2id v1.3 with BouncyCastle's implementation, which the IntelliJ Platform ships on its core class path
     * (`intellij.libraries.bouncy.castle.provider`), so the plugin bundles no crypto library of its own.
     */
    fun argon2id(password: ByteArray, salt: ByteArray, iterations: Int, memoryKiB: Int, parallelism: Int): ByteArray = try {
        val parameters = org.bouncycastle.crypto.params.Argon2Parameters.Builder(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_id)
            .withVersion(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKiB)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        ByteArray(32).also { out ->
            org.bouncycastle.crypto.generators.Argon2BytesGenerator().run {
                init(parameters)
                generateBytes(password, out)
            }
        }
    } catch (e: LinkageError) {
        throw SecretProviderException(Kind.CONFIGURATION, "This IDE has no Argon2 implementation; change the account's KDF to PBKDF2 or use the Bitwarden CLI method", e)
    } catch (e: OutOfMemoryError) {
        throw SecretProviderException(Kind.CONFIGURATION, "Not enough memory for the account's Argon2 settings ($memoryKiB KiB); lower them in the web vault or use the Bitwarden CLI method")
    }

    /** UTF-8 bytes of [chars] without an intermediate String (the caller zeroes the result). */
    fun utf8(chars: CharArray): ByteArray {
        val buffer = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(chars))
        val bytes = ByteArray(buffer.remaining())
        buffer.get(bytes)
        if (buffer.hasArray()) buffer.array().fill(0)
        return bytes
    }

    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun unb64(text: String): ByteArray = try {
        Base64.getDecoder().decode(text)
    } catch (e: IllegalArgumentException) {
        malformed()
    }

    /** Zeroes [bytes] (a key or password copy) after use. */
    fun wipe(vararg bytes: ByteArray?) = bytes.forEach { it?.fill(0) }
}
