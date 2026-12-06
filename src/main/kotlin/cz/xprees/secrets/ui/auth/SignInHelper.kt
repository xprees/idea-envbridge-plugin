package cz.xprees.secrets.ui.auth

import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SignOutOffer
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.SecretsNotifications

/** Runs sign-in and sign-out in the background (a browser sign-in waits for the user for up to a few minutes). */
object SignInHelper {
    fun signIn(project: Project?, connection: SecretConnection, onDone: (Boolean) -> Unit = {}) {
        object : Task.Backgroundable(project, SecretsBundle.message("signin.progress", connection.name), true) {
            private var account: String? = null

            override fun run(indicator: ProgressIndicator) {
                indicator.isIndeterminate = true
                account = SecretsService.getInstance().client(connection).signIn(IdeSignInInteraction(project, indicator))
            }

            override fun onSuccess() {
                SecretsService.getInstance().invalidate(connection.id)
                SecretsAppSettings.getInstance().fireChanged()
                SecretsNotifications.info(project, SecretsBundle.message("signin.done", connection.name), account.orEmpty())
                onDone(true)
            }

            override fun onThrowable(error: Throwable) {
                if ((error as? SecretProviderException)?.kind != SecretProviderException.Kind.CANCELLED) {
                    SecretsNotifications.error(project, SecretsBundle.message("signin.failed", connection.name), error.message ?: error.toString())
                }
                onDone(false)
            }

            override fun onCancel() = onDone(false)
        }.queue()
    }

    fun signOut(project: Project?, connection: SecretConnection, onDone: () -> Unit = {}) {
        object : Task.Backgroundable(project, SecretsBundle.message("signout.progress", connection.name), false) {
            private var offer: SignOutOffer? = null

            override fun run(indicator: ProgressIndicator) {
                val client = SecretsService.getInstance().client(connection)
                client.signOut()
                offer = client.signOutOffer()
            }

            override fun onFinished() {
                SecretsService.getInstance().invalidate(connection.id)
                SecretsAppSettings.getInstance().fireChanged()
                offer?.let { offer(project, connection, it) }
                onDone()
            }
        }.queue()
    }

    /** Offers what else Sign Out could do outside the IDE; nothing happens unless the user clicks the action. */
    private fun offer(project: Project?, connection: SecretConnection, offer: SignOutOffer) {
        SecretsNotifications.info(
            project,
            SecretsBundle.message("signout.done", connection.name),
            offer.text,
            listOf(
                offer.actionText to {
                    object : Task.Backgroundable(project, offer.actionText, false) {
                        override fun run(indicator: ProgressIndicator) = offer.run()

                        override fun onSuccess() = SecretsNotifications.info(project, offer.actionText, SecretsBundle.message("signout.offer.done"))

                        override fun onThrowable(error: Throwable) = SecretsNotifications.error(project, offer.actionText, error.message ?: error.toString())
                    }.queue()
                },
            ),
        )
    }
}
