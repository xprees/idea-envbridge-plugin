package cz.xprees.secrets.integration

import cz.xprees.secrets.cloudflare.CloudflareAuthMethods
import cz.xprees.secrets.cloudflare.CloudflareProvider
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.model.SecretScope
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.provider.SignInInteraction
import cz.xprees.secrets.core.resolve.LaunchSecretResolver
import cz.xprees.secrets.core.resolve.SecretsService
import org.assertj.core.api.Assertions.assertThat

/**
 * Cloudflare (opt-in, against a real account). Needs:
 * - `ENVBRIDGE_IT_CF_API_TOKEN`: an API token with Account › Secrets Store Edit (and, for the Worker test, Workers Scripts Edit)
 * - `ENVBRIDGE_IT_CF_ACCOUNT_ID`: the account to use (it must have a Secrets Store)
 * - optionally `ENVBRIDGE_IT_CF_WORKER`: a throwaway Worker script whose secrets the test may change (changing a secret deploys it)
 *
 * Skips when the token or account is missing. Creates secrets named `ENVBRIDGE_IT_…` and deletes them again.
 */
class CloudflareIntegrationTest : OptionalAccountTests() {
    override val required = listOf("ENVBRIDGE_IT_CF_API_TOKEN", "ENVBRIDGE_IT_CF_ACCOUNT_ID")
    override val secretKeys = listOf(CloudflareAuthMethods.OPTION_API_TOKEN)

    private val account get() = IntegrationEnv.require("ENVBRIDGE_IT_CF_ACCOUNT_ID")

    private fun connection() = register(
        SecretConnection(
            id = "it-cloudflare-${System.nanoTime()}",
            providerId = CloudflareProvider.ID,
            name = "Cloudflare IT",
            baseUrl = CloudflareProvider.API_URL,
            authMethodId = CloudflareAuthMethods.API_TOKEN,
            options = mapOf(CloudflareAuthMethods.OPTION_ACCOUNT_ID to account),
        ),
        mapOf(CloudflareAuthMethods.OPTION_API_TOKEN to IntegrationEnv.require("ENVBRIDGE_IT_CF_API_TOKEN")),
    )

    private object Interaction : SignInInteraction {
        override fun openBrowser(url: String) = Unit
        override fun isCancelled(): Boolean = false
    }

    fun `test signs in and lists the account's stores`() {
        if (!available()) return
        val connection = connection()
        val service = SecretsService.getInstance()
        assertThat(service.client(connection).signIn(Interaction)).startsWith("API token")
        val project = service.projects(connection, fresh = true).single { it.id == account }
        assertThat(project.environments.map { it.slug }).describedAs("the account needs a Secrets Store").anyMatch { it.startsWith("store:") }
    }

    fun `test a store secret is created, listed without its value, changed and deleted`() {
        if (!available()) return
        val connection = connection()
        val service = SecretsService.getInstance()
        val store = service.projects(connection, fresh = true).single { it.id == account }.environments.first { it.slug.startsWith("store:") }
        val scope = SecretScope(account, store.slug)
        val key = uniqueName("ENVBRIDGE_IT")
        try {
            service.createSecret(connection, scope, key, SecretValue("first"), "created by the EnvBridge integration test")
            val listed = service.secrets(connection, scope, fresh = true).single { it.key == key }
            assertThat(listed.valueHidden).isTrue()
            assertThat(listed.value.isEmpty).isTrue()
            service.updateSecret(connection, scope, key, SecretValue("second"), "changed")
            assertThat(service.secrets(connection, scope, fresh = true).single { it.key == key }.comment).isEqualTo("changed")
            // A launch leaves the reference out instead of failing
            val resolver = LaunchSecretResolver.getInstance(project)
            val result = resolver.resolve(resolver.plan(mapOf("X" to "cloudflare://${store.slug.replace(':', '/')}/$key?account=$account")))
            assertThat(result.environment).doesNotContainKey("X")
        } finally {
            runCatching { service.deleteSecrets(connection, scope, listOf(key)) }
        }
        assertThat(service.secrets(connection, scope, fresh = true).map { it.key }).doesNotContain(key)
    }

    fun `test a Worker secret is put and deleted`() {
        if (!available()) return
        val worker = IntegrationEnv.get("ENVBRIDGE_IT_CF_WORKER") ?: run {
            println("SKIPPED ${javaClass.simpleName}.$name: set ENVBRIDGE_IT_CF_WORKER to a throwaway Worker to run it")
            return
        }
        val connection = connection()
        val service = SecretsService.getInstance()
        val scope = SecretScope(account, "worker:$worker")
        val key = uniqueName("ENVBRIDGE_IT")
        try {
            service.createSecret(connection, scope, key, SecretValue("worker-value"))
            assertThat(service.secrets(connection, scope, fresh = true).map { it.key }).contains(key)
        } finally {
            runCatching { service.deleteSecrets(connection, scope, listOf(key)) }
        }
    }
}
