package cz.xprees.secrets

import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.BitwardenCrypto.Kdf
import cz.xprees.secrets.bitwarden.BitwardenCrypto.KdfType
import cz.xprees.secrets.bitwarden.BitwardenTotp
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.core.provider.SecretProviderException
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.Test
import java.security.KeyPairGenerator
import java.time.Instant

/**
 * Bitwarden's cryptography against the test vectors of Bitwarden's own SDK (bitwarden/sdk-internal: crates/bitwarden-crypto
 * keys/master_key.rs, keys/kdf.rs, enc_string/asymmetric.rs and symmetric.rs; crates/bitwarden-vault totp.rs) and RFC 6238.
 */
class BitwardenCryptoTest {
    private fun ints(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    @Test
    fun `PBKDF2 master password hash, the salt being the email in any case and with blanks`() {
        val kdf = Kdf(KdfType.PBKDF2, 100_000)
        for (email in listOf("test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com")) {
            val masterKey = BitwardenCrypto.masterKey("asdfasdf".toCharArray(), email, kdf)
            assertThat(BitwardenCrypto.masterPasswordHash(masterKey, "asdfasdf".toCharArray())).isEqualTo("wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=")
        }
    }

    @Test
    fun `Argon2id master password hash`() {
        val masterKey = BitwardenCrypto.masterKey("asdfasdf".toCharArray(), "test_salt", Kdf(KdfType.ARGON2ID, 4, 32, 2))
        assertThat(BitwardenCrypto.masterPasswordHash(masterKey, "asdfasdf".toCharArray())).isEqualTo("PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=")
    }

    @Test
    fun `master keys and the stretched key`() {
        val pbkdf2 = BitwardenCrypto.masterKey("67t9b5g67$%Dh89n".toCharArray(), "test_key", Kdf(KdfType.PBKDF2, 10_000))
        assertThat(pbkdf2).isEqualTo(
            ints(31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75),
        )
        val argon = BitwardenCrypto.masterKey("67t9b5g67$%Dh89n".toCharArray(), "test_key", Kdf(KdfType.ARGON2ID, 4, 32, 2))
        assertThat(argon).isEqualTo(
            ints(207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147, 237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242),
        )
        val stretched = BitwardenCrypto.stretch(pbkdf2)
        assertThat(stretched.enc).isEqualTo(
            ints(111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96),
        )
        assertThat(stretched.mac).isEqualTo(
            ints(221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127, 166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155),
        )
    }

    @Test
    fun `weak or unknown key derivation settings are refused`() {
        assertThatThrownBy { Kdf.of(0, 1_000, null, null) }.isInstanceOf(SecretProviderException::class.java).hasMessageContaining("too weak")
        assertThatThrownBy { Kdf.of(1, 1, 64, 4) }.hasMessageContaining("Argon2id")
        assertThatThrownBy { Kdf.of(1, 3, 8, 4) }.hasMessageContaining("Argon2id")
        assertThatThrownBy { Kdf.of(7, 3, 64, 4) }.hasMessageContaining("unknown key derivation")
    }

    @Test
    fun `type 2 round trip, and a changed MAC, ciphertext or key is refused before decrypting`() {
        val key = SymmetricKey.generate()
        val enc = BitwardenCrypto.encryptString("p@ss wörd ✓", key)
        assertThat(enc).startsWith("2.")
        assertThat(enc.substringAfter('.').split('|')).hasSize(3)
        assertThat(BitwardenCrypto.decryptString(enc, key)).isEqualTo("p@ss wörd ✓")
        // Every encryption has its own IV
        assertThat(BitwardenCrypto.encryptString("p@ss wörd ✓", key)).isNotEqualTo(enc)

        val (iv, data, mac) = enc.substringAfter('.').split('|')
        val flipped = BitwardenCrypto.b64(BitwardenCrypto.unb64(mac).also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertThatThrownBy { BitwardenCrypto.decrypt("2.$iv|$data|$flipped", key) }.hasMessageContaining("integrity check (MAC)")
        val otherData = BitwardenCrypto.encryptString("other", key).substringAfter('.').split('|')[1]
        assertThatThrownBy { BitwardenCrypto.decrypt("2.$iv|$otherData|$mac", key) }.hasMessageContaining("MAC")
        assertThatThrownBy { BitwardenCrypto.decrypt(enc, SymmetricKey.generate()) }.hasMessageContaining("MAC")
    }

    @Test
    fun `malformed type 2 values are refused`() {
        val key = SymmetricKey.generate()
        // The first two from the SDK's parse_strict tests: a 4-byte IV, a 4-byte MAC
        for (bad in listOf("2.AAECAw==|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "2.AAECAwQFBgcICQoLDA0ODw==|Y3Q=|AAECAw==", "2.!!!!|Y3Q=|AA==", "nonsense", "2.onlyone")) {
            assertThatThrownBy { BitwardenCrypto.decrypt(bad, key) }.isInstanceOf(SecretProviderException::class.java).hasMessageContaining("malformed")
        }
    }

    @Test
    fun `type 0 (no MAC), deprecated and unknown types are refused with a clear message`() {
        val key = SymmetricKey.generate()
        assertThatThrownBy { BitwardenCrypto.decrypt("0.NQfjHLr6za7VQVAbrpL81w==|wfrjmyJ0bfwkQlySrhw8dA==", key) }
            .hasMessageContaining("type 0").hasMessageContaining("without integrity protection")
        assertThatThrownBy {
            BitwardenCrypto.decrypt("0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=", key)
        }.hasMessageContaining("type 0")
        assertThatThrownBy { BitwardenCrypto.decrypt("1.AA==|AA==|AA==", key) }.hasMessageContaining("deprecated")
        assertThatThrownBy { BitwardenCrypto.decrypt("7.AA==", key) }.hasMessageContaining("type 7")
        assertThatThrownBy { BitwardenCrypto.decrypt("8.ABC", key) }.hasMessageContaining("unknown encryption type (8)")
    }

    @Test
    fun `a user key protected by the master key, and a wrong master password`() {
        val masterKey = BitwardenCrypto.masterKey("correct horse".toCharArray(), "dev@example.com", Kdf(KdfType.PBKDF2, 5_000))
        val userKey = SymmetricKey.generate()
        val protected = BitwardenCrypto.encrypt(userKey.bytes(), BitwardenCrypto.stretch(masterKey))
        assertThat(BitwardenCrypto.decryptUserKey(protected, masterKey).bytes()).isEqualTo(userKey.bytes())

        val wrong = BitwardenCrypto.masterKey("battery staple".toCharArray(), "dev@example.com", Kdf(KdfType.PBKDF2, 5_000))
        assertThatThrownBy { BitwardenCrypto.decryptUserKey(protected, wrong) }
            .isInstanceOf(SecretProviderException::class.java)
            .hasMessage("The master password is wrong")
            .matches { (it as SecretProviderException).kind == SecretProviderException.Kind.AUTH_REQUIRED }
    }

    @Test
    fun `RSA-OAEP organization keys, SHA-256 (type 3) and SHA-1 (type 4)`() {
        val pkcs8 = BitwardenCrypto.unb64(SDK_TEST_PRIVATE_KEY)
        val sha256 = BitwardenCrypto.rsaDecrypt(TYPE_3, pkcs8)
        val sha1 = BitwardenCrypto.rsaDecrypt(TYPE_4, pkcs8)
        // Both vectors wrap the SDK's seeded test key: the same 64 bytes (an AES-256 + HMAC-SHA256 key)
        assertThat(sha256).hasSize(64)
        assertThat(sha1).isEqualTo(sha256)
        assertThatThrownBy { BitwardenCrypto.rsaDecrypt("2.AA==|AA==|AA==", pkcs8) }.isInstanceOf(SecretProviderException::class.java)
    }

    @Test
    fun `RSA type 4 round trip under a public key (how organization keys are shared)`() {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val key = SymmetricKey.generate().bytes()
        val enc = BitwardenCrypto.rsaEncrypt(key, pair.public.encoded)
        assertThat(enc).startsWith("4.")
        assertThat(BitwardenCrypto.rsaDecrypt(enc, pair.private.encoded)).isEqualTo(key)
    }

    @Test
    fun `keys never show in toString`() {
        val key = SymmetricKey.generate()
        assertThat(key.toString()).doesNotContain(BitwardenCrypto.b64(key.enc))
    }

    // ---- TOTP ----

    private val at2023 = Instant.parse("2023-01-01T00:00:00Z").toEpochMilli()

    @Test
    fun `TOTP codes as Bitwarden computes them`() {
        assertThat(BitwardenTotp.code("WQIQ25BRKZYCJVYP", at2023)).isEqualTo("194506")
        assertThat(BitwardenTotp.code("PIUDISEQYA", at2023)).isEqualTo("829846")
        // Characters outside the base32 alphabet are ignored
        assertThat(BitwardenTotp.code("PIUD1IS!EQYA=", at2023)).isEqualTo("829846")
        assertThat(BitwardenTotp.code("ddfdf", at2023)).isEqualTo("932653")
        assertThat(BitwardenTotp.code("HJSGFJHDFDJDJKSDFD", at2023)).isEqualTo("000034")
        assertThat(BitwardenTotp.code("KAKFJWOSFJ12NWL", at2023)).isEqualTo("093430")
        assertThat(BitwardenTotp.code("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", at2023)).isEqualTo("7W6CJ")
        assertThat(BitwardenTotp.code("steam://ABCD123", at2023)).isEqualTo("N26DF")
        assertThat(BitwardenTotp.base32("WQIQ25BRKZYCJVYP")).isEqualTo(ints(180, 17, 13, 116, 49, 86, 112, 36, 215, 15))
        assertThat(BitwardenTotp.base32("ABCD123")).isEqualTo(ints(0, 68, 61))
    }

    @Test
    fun `otpauth URIs with their parameters`() {
        assertThat(BitwardenTotp.code("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP", at2023)).isEqualTo("194506")
        assertThat(BitwardenTotp.code("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP&period=60", at2023)).isEqualTo("730364")
        assertThat(BitwardenTotp.code("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP&algorithm=SHA256", at2023)).isEqualTo("842615")
        assertThatThrownBy { BitwardenTotp.code("otpauth://hotp/x?secret=AAAA", at2023) }.hasMessageContaining("not a TOTP")
    }

    @Test
    fun `RFC 6238 test vectors (SHA-1, 8 digits)`() {
        // The RFC's seed is the ASCII "12345678901234567890", base32-encoded
        val seed = "otpauth://totp/rfc?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
        mapOf(59L to "94287082", 1111111109L to "07081804", 1111111111L to "14050471", 1234567890L to "89005924", 2000000000L to "69279037", 20000000000L to "65353130")
            .forEach { (seconds, code) -> assertThat(BitwardenTotp.code(seed, seconds * 1000)).describedAs("T=$seconds").isEqualTo(code) }
    }

    companion object {
        /** The SDK's RSA test key (enc_string/asymmetric.rs), PKCS#8, base64. */
        private const val SDK_TEST_PRIVATE_KEY =
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCXRVrCX+2hfOQS8HzYUS2oc/jGVTZpv+/Ryuoh9d8ihYX9dd0cYh2tl6KWdFc88lPUH11Oxqy20Rk2" +
                "e5r/RF6T9yM0Me3NPnaKt+hlhLtfoc0h86LnhD56A9FDUfuI0dVnPcrwNv0YJIo94LwxtbqBULNvXl6wJ7WAbODrCQy5ZgMVg+iH+gGpwiqsZqHt+KuoHWcN53MSPDfa" +
                "F4/YMB99U3TziJMOOJask1TEEnakMPln11PczNDazT17DXIxYrbPfutPdh6sLs6AQOajdZijfEvepgnOe7cQ7aeatiOJFrjTApKPGxOVRzEMX4XS4xbyhH0QxQeB6l16" +
                "l8C0uxIBAgMBAAECggEASaWfeVDA3cVzOPFSpvJm20OTE+R6uGOU+7vh36TX/POq92qBuwbd0h0oMD32FxsXywd2IxtBDUSiFM9699qufTVuM0Q3tZw6lHDTOVG08+tP" +
                "dr8qSbMtw7PGFxN79fHLBxejjO4IrM9lapjWpxEF+11x7r+wM+0xRZQ8sNFYG46aPfIaty4BGbL0I2DQ2y8I57iBCAy69eht59NLMm27fRWGJIWCuBIjlpfzET1j2HLX" +
                "UIh5bTBNzqaN039WH49HczGE3mQKVEJZc/efk3HaVd0a1Sjzyn0QY+N1jtZN3jTRbuDWA1AknkX1LX/0tUhuS3/7C3ejHxjw4Dk1ZLo5/QKBgQDIWvqFn0+IKRSu6Ua2" +
                "hDsufIHHUNLelbfLUMmFthxabcUn4zlvIscJO00Tq/ezopSRRvbGiqnxjv/mYxucvOUBeZtlus0Q9RTACBtw9TGoNTmQbEunJ2FOSlqbQxkBBAjgGEppRPt30iGj/VjA" +
                "hCATq2MYOa/X4dVR51BqQAFIEwKBgQDBSIfTFKC/hDk6FKZlgwvupWYJyU9RkyfstPErZFmzoKhPkQ3YORo2oeAYmVUbS9I2iIYpYpYQJHX8jMuCbCz4ONxTCuSIXYQY" +
                "UcUq4PglCKp31xBAE6TN8SvhfME9/MvuDssnQinAHuF0GDAhF646T3LLS1not6Vszv7brwSoGwKBgQC88v/8cGfi80ssQZeMnVvq1UTXIeQcQnoY5lGHJl3K8mbS3TnX" +
                "E6c9j417Fdz+rj8KWzBzwWXQB5pSPflWcdZO886Xu/mVGmy9RWgLuVFhXwCwsVEPjNX5ramRb0/vY0yzenUCninBsIxFSbIfrPtLUYCc4hpxr+sr2Mg/y6jpvQKBgBez" +
                "MRRs3xkcuXepuI2R+BCXL1/b02IJTUf1F+1eLLGd7YV0H+J3fgNc7gGWK51hOrF9JBZHBGeOUPlaukmPwiPdtQZpu4QNE3l37VlIpKTF30E6mb+BqR+nht3rUjarnMXg" +
                "AoEZ18y6/KIjpSMpqC92Nnk/EBM9EYe6Cf4eA9ApAoGAeqEUg46UTlJySkBKURGpIs3v1kkf5I0X8DnOhwb+HPxNaiEdmO7ckm8+tPVgppLcG0+tMdLjigFQiDUQk2y3" +
                "WjyxP5ZvXu7U96jaJRI8PFMoE06WeVYcdIzrID2HvqH+w0UQJFrLJ/0Mn4stFAEzXKZBokBGnjFnTnKcs7nv/O8="
        private const val TYPE_3 =
            "3.SUx5gWrgmAKs/S1BoQrqOmx2Hl5fPVBVHokW17Flvm4TpBnJJRkfoitp7Jc4dfazPYjWGlckJz6X+qe+/AWilS1mxtzS0PmDy7tS5xP0GRlB39dstCd5jDw1wPmTbXiLcQ5VTvzpRAfRMEYVveTsEvVTByvEYAGSn4TnCsUDykyhRbD0YcJ4r1KHLs1b3BCBy2M1Gl5nmwckH08CAXaf8VfuBFStAGRKueovqp4euneQla+4G4fXdVvb8qKPnu0iVuALIE6nUNmeOiA3xN3d+akMxbbGxrQ1Ca4TYWjHVdj9C6abngQHkjKNYQwGUXrYo160hP4LIHn/huK6bZe5dQ=="
        private const val TYPE_4 =
            "4.DMD1D5r6BsDDd7C/FE1eZbMCKrmryvAsCKj6+bO54gJNUxisOI7SDcpPLRXf+JdhqY15pT+wimQ5cD9C+6OQ6s71LFQHewXPU29l9Pa1JxGeiKqp37KLYf+1IS6UB2K3ANN35C52ZUHh2TlzIS5RuntxnpCw7APbcfpcnmIdLPJBtuj/xbFd6eBwnI3GSe5qdS6/Ixdd0dgsZcpz3gHJBKmIlSo0YN60SweDq3kTJwox9xSqdCueIDg5U4khc7RhjYx8b33HXaNJj3DwgIH8iLj+lqpDekogr630OhHG3XRpvl4QzYO45bmHb8wAh67Dj70nsZcVg6bAEFHdSFohww=="
    }
}
