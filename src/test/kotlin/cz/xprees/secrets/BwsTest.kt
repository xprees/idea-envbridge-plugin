package cz.xprees.secrets

import com.google.gson.JsonParser
import cz.xprees.secrets.bitwarden.BitwardenCrypto
import cz.xprees.secrets.bitwarden.SymmetricKey
import cz.xprees.secrets.bws.BwsAccessToken
import cz.xprees.secrets.bws.BwsGrammar
import cz.xprees.secrets.core.model.ProviderProject
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.SecretReference
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.nio.charset.StandardCharsets

/**
 * Bitwarden Secrets Manager: the access token and its key against the Bitwarden SDK's test vectors (bitwarden-crypto 4.0.0
 * keys/shareable_key.rs, bitwarden-core 4.0.0 auth/access_token.rs, bitwarden-sm 4.0.0 client_secrets.rs), and the bws://
 * grammar.
 */
class BwsTest {
    @Before
    fun setUp() {
        SecretReference.grammarOverrides["bws"] = BwsGrammar
    }

    @After
    fun tearDown() {
        SecretReference.grammarOverrides.remove("bws")
    }

    private fun b64(key: SymmetricKey) = BitwardenCrypto.b64(key.bytes())

    @Test
    fun `shareable key derivation matches the SDK`() {
        assertThat(b64(BwsAccessToken.shareableKey("&/\$%F1a895g67HlX".toByteArray(), "test_key", null)))
            .isEqualTo("4PV6+PcmF2w7YHRatvyMcVQtI7zvCyssv/wFWmzjiH6Iv9altjmDkuBD1aagLVaLezbthbSe+ktR+U6qswxNnQ==")
        assertThat(b64(BwsAccessToken.shareableKey("67t9b5g67\$%Dh89n".toByteArray(), "test_key", "test")))
            .isEqualTo("F9jVQmrACGx9VUPjuzfMYDjr726JtL300Y3Yg+VYUnVQtQ1s8oImJ5xtp1KALC9h2nav04++1LDW4iFD+infng==")
    }

    @Test
    fun `access token parses as the SDK parses it`() {
        val token = BwsAccessToken.parse(MockBws.SDK_TOKEN)
        assertThat(token.id).isEqualTo("ec2c1d46-6a4b-4751-a310-af9601317f2d")
        assertThat(token.clientSecret).isEqualTo("C2IgxjjLF7qSshsbwe8JGcbM075YXw")
        assertThat(b64(token.key)).isEqualTo("H9/oIRLtL9nGCQOVDjSMoEbJsjWXSOCb3qeyDt6ckzS3FhyboEDWyTP/CQfbIszNmAVg2ExFganG1FVFGXO/Jg==")
        assertThat(token.toString()).doesNotContain("C2Igxj")
        // Padding is optional
        assertThat(b64(BwsAccessToken.parse(MockBws.SDK_TOKEN.removeSuffix("==")).key)).isEqualTo(b64(token.key))
        assertThat(BwsAccessToken.problem(MockBws.SDK_TOKEN)).isNull()
    }

    @Test
    fun `malformed access tokens fail without repeating the token`() {
        val good = MockBws.SDK_TOKEN
        val bad = listOf(
            good.replaceFirst("0.", "1."), // version 1
            good.replace(':', '.'), // no key separator
            good.removePrefix("0."), // no version
            good.replace("ec2c1d46-6a4b-4751-a310-af9601317f2d", "not-a-uuid"),
            good.substringBefore(':') + ":AAAA", // a key of 3 bytes
            good.substringBefore(':') + ":***", // not base64
            "",
        )
        for (text in bad) {
            assertThatThrownBy { BwsAccessToken.parse(text) }.isInstanceOf(SecretProviderException::class.java)
                .satisfies({ assertThat(it.message).doesNotContain("C2IgxjjLF7qSshsbwe8JGcbM075YXw").doesNotContain("X8vbvA0b") })
            assertThat(BwsAccessToken.problem(text)).isNotNull()
        }
    }

    @Test
    fun `the SDK's login payload and secret decrypt with the access token's key`() {
        val token = BwsAccessToken.parse(MockBws.SDK_TOKEN)
        val payload = JsonParser.parseString(String(BitwardenCrypto.decrypt(MockBws.SDK_PAYLOAD, token.key), StandardCharsets.UTF_8)).asJsonObject
        val organizationKey = SymmetricKey.of(BitwardenCrypto.unb64(payload.get("encryptionKey").asString))
        for (enc in listOf(MockBws.SDK_KEY, MockBws.SDK_VALUE, MockBws.SDK_NOTE)) {
            assertThat(BitwardenCrypto.decryptString(enc, organizationKey)).isEqualTo("TEST")
        }
        // A tampered MAC is refused before decrypting
        val tampered = MockBws.SDK_VALUE.substringBeforeLast('|') + "|" + "A".repeat(43) + "="
        assertThatThrownBy { BitwardenCrypto.decryptString(tampered, organizationKey) }.isInstanceOf(SecretProviderException::class.java)
    }

    private fun parse(text: String) = SecretReference.parse(text, listOf("bws"))!!

    @Test
    fun `references name a project and a key`() {
        parse("bws://DB_PASSWORD").let {
            assertThat(it.key).isEqualTo("DB_PASSWORD")
            assertThat(it.projectId).isNull()
        }
        parse("bws://Backend/DB_PASSWORD?connection=Work").let {
            assertThat(it.key).isEqualTo("DB_PASSWORD")
            assertThat(it.projectId).isEqualTo("Backend")
            assertThat(it.connectionId).isEqualTo("Work")
        }
        parse("bws://My Project/team%2Fdb").let {
            assertThat(it.projectId).isEqualTo("My Project")
            assertThat(it.key).isEqualTo("team/db")
        }
        assertThat(parse("bws://Backend/*").isScope).isTrue()
        assertThat(parse("bws://Backend/**").isScope).isTrue()
        assertThat(parse("bws://*").let { it.isScope && it.projectId == null }).isTrue()
        assertThat(parse("bws://Backend/%2A").key).isEqualTo("*")
        for (bad in listOf("bws://a/b/c", "bws://a//b", "bws://*/KEY", "bws://KEY?environment=prod", "bws:// KEY", "bws://a/%zz")) {
            assertThatThrownBy { parse(bad) }.`as`(bad).isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    @Test
    fun `formatting round-trips and encodes what can't be written raw`() {
        for (text in listOf("bws://DB_PASSWORD", "bws://Backend/DB_PASSWORD", "bws://My Project/team%2Fdb", "bws://Backend/*", "bws://Backend/%2A", "bws://Backend/KEY?connection=Work")) {
            assertThat(parse(text).format()).isEqualTo(text)
        }
        assertThat(BwsGrammar.encode(" padded ")).isEqualTo("%20padded%20")
        assertThat(BwsGrammar.encode("a b")).isEqualTo("a b")
        assertThat(BwsGrammar.encode("50%/x?")).isEqualTo("50%25%2Fx%3F")
        assertThat(BwsGrammar.encode("Ünïcødé")).isEqualTo("Ünïcødé")
        assertThat(parse("bws://" + BwsGrammar.encode(" a/b?c#%") ).key).isEqualTo(" a/b?c#%")
    }

    @Test
    fun `building leaves out the bound project, and projects are named by name when they can be`() {
        val scope = SecretScope(projectId = "p1", environment = "default", path = "/")
        assertThat(BwsGrammar.build("bws", scope, "KEY", SecretReference.Defaults("p1", "default")).format()).isEqualTo("bws://KEY")
        assertThat(BwsGrammar.build("bws", scope, "KEY", SecretReference.Defaults("p2", "default")).format()).isEqualTo("bws://p1/KEY")
        assertThat(BwsGrammar.projectName(ProviderProject("id-1", "Backend", "id-1", emptyList()))).isEqualTo("Backend")
        assertThat(BwsGrammar.projectName(ProviderProject("id-1", "a/b", "id-1", emptyList()))).isEqualTo("id-1")
        assertThat(BwsGrammar.completionContext("Back")).isEqualTo(ReferenceCompletion.Project("Back"))
        assertThat(BwsGrammar.completionContext("Backend/DB")).isEqualTo(ReferenceCompletion.Key("DB", "Backend", "/"))
        assertThat(BwsGrammar.completionContext("a/b/c")).isNull()
    }
}
