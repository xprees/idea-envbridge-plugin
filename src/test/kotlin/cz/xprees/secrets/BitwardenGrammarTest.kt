package cz.xprees.secrets

import cz.xprees.secrets.bitwarden.BitwardenGrammar
import cz.xprees.secrets.bitwarden.BitwardenProvider
import cz.xprees.secrets.bitwarden.BitwardenTree
import cz.xprees.secrets.bitwarden.BwCipher
import cz.xprees.secrets.bitwarden.BwCollection
import cz.xprees.secrets.bitwarden.BwField
import cz.xprees.secrets.bitwarden.BwFolder
import cz.xprees.secrets.bitwarden.BwLogin
import cz.xprees.secrets.bitwarden.BwOrganization
import cz.xprees.secrets.bitwarden.BwVault
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.reference.ReferenceCompletion
import cz.xprees.secrets.core.reference.SecretReference
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.After
import org.junit.Before
import org.junit.Test

class BitwardenGrammarTest {
    @Before
    fun setUp() {
        SecretReference.grammarOverrides["bw"] = BitwardenGrammar
    }

    @After
    fun tearDown() {
        SecretReference.grammarOverrides.remove("bw")
    }

    private fun parse(text: String) = SecretReference.parse(text, listOf("infisical", "bw"))!!

    @Test
    fun `folder, item and field`() {
        val ref = parse("bw://Work/Database/password")
        assertThat(ref.projectId).isEqualTo(BitwardenProvider.PROJECT)
        assertThat(ref.path).isEqualTo("/Work/Database")
        assertThat(ref.key).isEqualTo("password")
        assertThat(ref.environment).isNull()
        assertThat(ref.format()).isEqualTo("bw://Work/Database/password")
        assertThat(ref.scope(SecretReference.Defaults("other", "default"))).isEqualTo(SecretScope("vault", "default", "/Work/Database"))
    }

    @Test
    fun `an item in no folder, nested folders, spaces and the connection`() {
        assertThat(parse("bw://GitHub/totp").path).isEqualTo("/GitHub")
        val nested = parse("bw://Work/Prod/AWS Keys/secret access key?connection=Team")
        assertThat(nested.path).isEqualTo("/Work/Prod/AWS Keys")
        assertThat(nested.key).isEqualTo("secret access key")
        assertThat(nested.connectionId).isEqualTo("Team")
        assertThat(nested.format()).isEqualTo("bw://Work/Prod/AWS Keys/secret access key?connection=Team")
        // Percent-encoded names, stars as names
        val odd = parse("bw://My%3A%20Folder/%2A/x")
        assertThat(odd.path).isEqualTo("/My: Folder/*")
        assertThat(odd.format()).isEqualTo("bw://My%3A Folder/%2A/x")
    }

    @Test
    fun `scope imports`() {
        val item = parse("bw://Work/Database/*")
        assertThat(item.isScope).isTrue()
        assertThat(item.recursive).isFalse()
        assertThat(item.path).isEqualTo("/Work/Database")
        assertThat(item.format()).isEqualTo("bw://Work/Database/*")
        val folder = parse("bw://Work/**")
        assertThat(folder.recursive).isTrue()
        assertThat(folder.path).isEqualTo("/Work")
        assertThat(folder.format()).isEqualTo("bw://Work/**")
        val vault = parse("bw://**")
        assertThat(vault.recursive).isTrue()
        assertThat(vault.path).isNull()
        assertThat(vault.format()).isEqualTo("bw://**")
    }

    @Test
    fun `malformed references`() {
        assertThatThrownBy { parse("bw://password") }.hasMessageContaining("needs an item and a field")
        assertThatThrownBy { parse("bw://*") }.hasMessageContaining("names no item")
        assertThatThrownBy { parse("bw://Work//password") }.hasMessageContaining("empty segment")
        assertThatThrownBy { parse("bw://Work/*/password") }.hasMessageContaining("only be the last")
        assertThatThrownBy { parse("bw://A/ B/c") }.hasMessageContaining("whitespace")
        assertThatThrownBy { parse("bw://A%2FB/c") }.hasMessageContaining("'/'")
        assertThatThrownBy { parse("bw://A/B/c?env=x") }.hasMessageContaining("Unknown parameter")
    }

    @Test
    fun `building and bound references`() {
        val grammar = BitwardenGrammar
        assertThat(grammar.build("bw", SecretScope("vault", "default", "/Work/DB"), "password", null).format()).isEqualTo("bw://Work/DB/password")
        assertThat(grammar.build("bw", SecretScope("vault", "default", "/"), null, null).format()).isEqualTo("bw://**")
        assertThat(grammar.build("bw", SecretScope("vault", "default", "/Work", recursive = true), null, null).format()).isEqualTo("bw://Work/**")
        assertThat(grammar.boundReference("bw", null, "X")).isNull()
        assertThat(grammar.boundReference("bw", SecretScope("vault", "default", "/"), "X")).isNull()
        assertThat(grammar.boundReference("bw", SecretScope("vault", "default", "/Work/DB"), "password")!!.format()).isEqualTo("bw://Work/DB/password")
        assertThat(grammar.boundReference("bw", SecretScope("vault", "default", "/Work/DB"), null)!!.format()).isEqualTo("bw://Work/DB/*")
    }

    @Test
    fun `completion contexts`() {
        assertThat(BitwardenGrammar.completionContext("")).isEqualTo(ReferenceCompletion.Folder("", "vault", "/", alsoKeys = false))
        assertThat(BitwardenGrammar.completionContext("Wo")).isEqualTo(ReferenceCompletion.Folder("Wo", "vault", "/", alsoKeys = false))
        assertThat(BitwardenGrammar.completionContext("Work/Data base/pa")).isEqualTo(ReferenceCompletion.Folder("pa", "vault", "/Work/Data base", alsoKeys = true))
        assertThat(BitwardenGrammar.completionContext("Work//")).isNull()
        assertThat(BitwardenGrammar.completionContext("Work/x?c")).isNull()
    }

    // ---- The vault as folders and keys ----

    private val vault = BwVault(
        account = "dev@example.com",
        folders = listOf(BwFolder("f-work", "Work"), BwFolder("f-prod", "Work/Prod"), BwFolder("f-dup1", "Dup"), BwFolder("f-solo", "Solo")),
        collections = listOf(BwCollection("c-eng", "o-1", "Engineering"), BwCollection("c-dup", "o-1", "Dup")),
        organizations = listOf(BwOrganization("o-1", "Acme")),
        ciphers = listOf(
            login("i-db", "Database", folder = "f-work", password = "s3cret", username = "admin", totp = "WQIQ25BRKZYCJVYP", uris = listOf("https://db", "https://db2"))
                .copy(notes = "the notes", fields = listOf(BwField("API_KEY", "k-1", BwField.HIDDEN), BwField("link", null, BwField.LINKED), BwField("password", "shadowed", BwField.TEXT), BwField("API_KEY", "dup", BwField.TEXT), BwField("flag", "true", BwField.BOOLEAN))),
            login("i-aws", "AWS", folder = "f-prod", password = "aws-pw"),
            login("i-gh", "GitHub", password = "gh-pw"),
            login("i-gh2", "github", password = "gh2-pw"),
            login("i-shared", "Shared", org = "o-1", collections = listOf("c-eng", "c-dup"), password = "org-pw").copy(viewPassword = false, fields = listOf(BwField("token", "t", BwField.HIDDEN), BwField("plain", "p", BwField.TEXT))),
            BwCipher("i-note", null, "f-solo", emptyList(), BwCipher.SECURE_NOTE, "Note", "note text", null, listOf(BwField("password", "from-field", BwField.HIDDEN))),
            BwCipher("i-bad", null, "f-solo", emptyList(), BwCipher.LOGIN, "i-bad", null, null, emptyList(), problem = "its organization's key is not available"),
        ),
    )

    private fun login(
        id: String,
        name: String,
        folder: String? = null,
        org: String? = null,
        collections: List<String> = emptyList(),
        password: String? = null,
        username: String? = null,
        totp: String? = null,
        uris: List<String> = emptyList(),
    ) = BwCipher(id, org, folder, collections, BwCipher.LOGIN, name, null, BwLogin(username, password, totp, uris), emptyList())

    private val tree = BitwardenTree(vault)

    @Test
    fun `varlock's bwp finds items as bw's search does, anywhere in the vault`() {
        val search = BitwardenTree(
            BwVault(
                "dev@example.com", vault.folders, vault.collections, vault.organizations,
                vault.ciphers + listOf(
                    login("0f8fad5b-d9cb-469f-a165-70867728950e", "Café Login", folder = "f-prod", username = "alice@acme.test", uris = listOf("https://login.acme.test/path", "data:text/plain,x")),
                    login("i-api", "API", password = "api"),
                    login("i-api-gw", "API Gateway", password = "gw"),
                ),
            ),
        )
        fun ids(query: String) = search.search(query).map { it.id }
        // A GUID is an ID only (not a search term); other queries search names in every folder and collection
        assertThat(ids("0F8FAD5B-D9CB-469F-A165-70867728950E")).containsExactly("0f8fad5b-d9cb-469f-a165-70867728950e")
        assertThat(ids("00000000-0000-0000-0000-000000000000")).isEmpty()
        assertThat(ids("AWS")).containsExactly("i-aws")
        assertThat(ids("Shared")).containsExactly("i-shared")
        // Every term somewhere, ignoring case and accents: name, username, URI host name, notes, or the start of the ID
        assertThat(ids("cafe")).containsExactly("0f8fad5b-d9cb-469f-a165-70867728950e")
        assertThat(ids("login alice")).containsExactly("0f8fad5b-d9cb-469f-a165-70867728950e")
        assertThat(ids("acme.test")).containsExactly("0f8fad5b-d9cb-469f-a165-70867728950e")
        assertThat(ids("text/plain")).isEmpty()
        assertThat(ids("0f8fad5b")).containsExactly("0f8fad5b-d9cb-469f-a165-70867728950e")
        assertThat(ids("the notes")).containsExactly("i-db")
        assertThat(ids("api")).containsExactlyInAnyOrder("i-api", "i-api-gw")
        assertThat(ids("  ")).isEmpty()

        // Fields as the plugin's extractBwItemField reads them
        assertThat(search.varlockField("Database", "password")).isEqualTo("s3cret")
        assertThat(search.varlockField("database", "username")).isEqualTo("admin")
        assertThat(search.varlockField("Database", "totp")).isEqualTo("WQIQ25BRKZYCJVYP")
        assertThat(search.varlockField("Database", "uri")).isEqualTo("https://db")
        assertThat(search.varlockField("Database", "notes")).isEqualTo("the notes")
        // Custom fields: the first of that name, ignoring case; a linked field is ""
        assertThat(search.varlockField("Database", "api_key")).isEqualTo("k-1")
        assertThat(search.varlockField("Database", "LINK")).isEqualTo("")
        assertThat(search.varlockField("Database", "flag")).isEqualTo("true")
        // A secure note has no login: "password" is not its custom field (built-in names are exact, as in the plugin)
        assertThatThrownBy { search.varlockField("note text", "password") }.hasMessage("Item \"Note\" has no password field")
        assertThatThrownBy { search.varlockField("GitHub", "x") }.hasMessageContaining("finds several items").hasMessageContaining("ID i-gh2")
        assertThatThrownBy { search.varlockField("api", "password") }.hasMessageContaining("\"API\" (login, ID i-api)").hasMessageContaining("\"API Gateway\"")
        assertThatThrownBy { search.varlockField("Database", "nope") }
            .hasMessageContaining("has no field \"nope\"").hasMessageContaining("custom fields: API_KEY, link, password, API_KEY, flag").hasMessageNotContaining("k-1")
        assertThat(search.varlockField("Nothing like it", "password")).isNull()
        // An organization that hides passwords: hidden fields and the password can't be read
        assertThatThrownBy { search.varlockField("Shared", "password") }.matches { (it as SecretProviderException).kind == SecretProviderException.Kind.FORBIDDEN }
        assertThatThrownBy { search.varlockField("Shared", "token") }.matches { (it as SecretProviderException).kind == SecretProviderException.Kind.FORBIDDEN }
        assertThat(search.varlockField("Shared", "plain")).isEqualTo("p")
    }

    private fun keys(path: String) = tree.secrets(SecretScope("vault", "default", path)).associate { it.key to it.value.reveal() }

    @Test
    fun `folders, nested folders, collections and items`() {
        assertThat(tree.folders("/").map { it.path })
            .containsExactly("/c-dup", "/f-dup1", "/Engineering", "/Solo", "/Work", "/i-gh", "/i-gh2")
        assertThat(tree.folders("/").first { it.path == "/f-dup1" }.name).isEqualTo("Dup (f-dup1)")
        assertThat(tree.folders("/Work").map { it.path }).containsExactly("/Work/Prod", "/Work/Database")
        assertThat(tree.folders("/Work/Prod").map { it.path }).containsExactly("/Work/Prod/AWS")
        assertThat(tree.folders("/Engineering").map { it.path }).containsExactly("/Engineering/Shared")
        assertThat(tree.folders("/Work/Database")).isEmpty()
        assertThatThrownBy { tree.folders("/Nope") }.matches { (it as SecretProviderException).kind == SecretProviderException.Kind.NOT_FOUND }
    }

    @Test
    fun `an item's keys - built-ins first, the TOTP code, the first URI, custom fields`() {
        val entries = tree.secrets(SecretScope("vault", "default", "/Work/Database"))
        assertThat(entries.map { it.key }).containsExactly("username", "password", "totp", "uri", "notes", "API_KEY", "flag")
        val values = entries.associate { it.key to it.value.reveal() }
        assertThat(values["password"]).isEqualTo("s3cret")
        assertThat(values["uri"]).isEqualTo("https://db")
        assertThat(values["API_KEY"]).isEqualTo("k-1")
        assertThat(values["flag"]).isEqualTo("true")
        assertThat(values["totp"]).matches("\\d{6}")
        assertThat(entries.first { it.key == "password" }.comment).isEqualTo("the notes")
        assertThat(entries.first { it.key == "notes" }.comment).isEmpty()
        assertThat(entries.first { it.key == "API_KEY" }.pathAliases).containsEntry("/i-db", "/Work/Database")
    }

    @Test
    fun `items by ID, names in other case, ambiguity`() {
        assertThat(keys("/i-aws")["password"]).isEqualTo("aws-pw")
        assertThat(keys("/work/database")["password"]).isEqualTo("s3cret")
        assertThat(keys("/Work/i-db")["password"]).isEqualTo("s3cret")
        // Exact names win over names in other case
        assertThat(keys("/GitHub")["password"]).isEqualTo("gh-pw")
        assertThat(keys("/github")["password"]).isEqualTo("gh2-pw")
        assertThatThrownBy { keys("/GITHUB") }
            .isInstanceOf(SecretProviderException::class.java)
            .hasMessageContaining("matches several items").hasMessageContaining("i-gh").hasMessageContaining("i-gh2").hasMessageContaining("by its ID")
            .hasMessageNotContaining("gh-pw")
        // A folder and a collection called "Dup"
        assertThatThrownBy { keys("/Dup/Shared") }
            .hasMessageContaining("matches several folders or collections").hasMessageContaining("f-dup1").hasMessageContaining("c-dup")
        assertThat(keys("/c-dup/Shared")).containsKey("plain")
    }

    @Test
    fun `organization items in several collections, hidden passwords`() {
        val entries = tree.secrets(SecretScope("vault", "default", "/Engineering/Shared"))
        val password = entries.first { it.key == "password" }
        assertThat(password.valueHidden).isTrue()
        assertThat(password.value.reveal()).isEmpty()
        assertThat(entries.first { it.key == "token" }.valueHidden).isTrue()
        assertThat(entries.first { it.key == "plain" }.value.reveal()).isEqualTo("p")
        assertThat(entries.first { it.key == "plain" }.pathAliases.keys).contains("/c-dup/Shared", "/i-shared")
    }

    @Test
    fun `non-login items read login names as custom fields, unreadable items fail`() {
        assertThat(keys("/Solo/Note")).containsEntry("password", "from-field").containsEntry("notes", "note text")
        assertThatThrownBy { keys("/Solo/i-bad") }.hasMessageContaining("can't be read")
    }

    @Test
    fun `containers hold no keys, recursive listings read each item once`() {
        assertThat(keys("/Work")).isEmpty()
        assertThat(keys("/")).isEmpty()
        assertThatThrownBy { keys("/Work/Nope") }.matches { (it as SecretProviderException).kind == SecretProviderException.Kind.NOT_FOUND }
        val all = tree.secrets(SecretScope("vault", "default", "/", recursive = true))
        // The unreadable item is left out; the org item appears once
        assertThat(all.map { it.path }.distinct()).containsExactlyInAnyOrder("/Solo/Note", "/Work/Database", "/Work/Prod/AWS", "/Engineering/Shared", "/i-gh", "/i-gh2")
        val work = tree.secrets(SecretScope("vault", "default", "/Work", recursive = true))
        assertThat(work.map { it.path }.distinct()).containsExactlyInAnyOrder("/Work/Database", "/Work/Prod/AWS")
    }

    @Test
    fun `targets of writes`() {
        val db = vault.ciphers.first { it.id == "i-db" }
        assertThat(BitwardenTree.target(db, "password")).isEqualTo(BitwardenTree.Companion.Target.Builtin(cz.xprees.secrets.bitwarden.BwBuiltin.PASSWORD))
        assertThat((BitwardenTree.target(db, "API_KEY") as BitwardenTree.Companion.Target.Field).index).isEqualTo(0)
        assertThat(BitwardenTree.target(db, "link")).isNull()
        assertThat(BitwardenTree.rawValue(db, BitwardenTree.target(db, "totp")!!)).isEqualTo("WQIQ25BRKZYCJVYP")
        assertThat(tree.isContainerPath("/Work")).isTrue()
        assertThat(tree.isContainerPath("/Work/Database")).isFalse()
    }
}
