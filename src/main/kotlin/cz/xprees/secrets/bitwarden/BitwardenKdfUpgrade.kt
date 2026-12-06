package cz.xprees.secrets.bitwarden

import com.intellij.openapi.progress.ProcessCanceledException
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.ProjectManager
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.core.model.SecretConnection
import cz.xprees.secrets.core.provider.SecretProviderException
import cz.xprees.secrets.core.provider.SecretProviderException.Kind
import cz.xprees.secrets.core.resolve.SecretsService
import cz.xprees.secrets.core.settings.SecretsAppSettings
import cz.xprees.secrets.run.SecretsNotifications
import cz.xprees.secrets.ui.auth.IdeSignInInteraction
import java.util.concurrent.ConcurrentHashMap

/**
 * The offer to raise a weak KDF (PBKDF2 below 600,000 rounds) of a Bitwarden account signed in with a native method. EnvBridge
 * never changes it on its own: after a native sign-in, and the first time a connection's vault is read in an IDE session (an
 * index, a launch, the tool window), a non-blocking notification says "weaker password hashing (N rounds)" and offers
 * **Upgrade security…** ([upgrade]: confirm, master password, [BitwardenNative.upgradeKdf]) and *Don't ask again for this
 * connection* (remembered in the settings, [SecretsAppSettings.AppState.bitwardenKdfNoticeOff]; not a secret).
 */
object BitwardenKdfUpgrade {
    private val checked: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** What a weak KDF shows: the notification; tests replace it. */
    @Volatile
    var notifier: (connection: SecretConnection, account: String, kdf: BitwardenCrypto.Kdf) -> Unit = ::notify

    /**
     * Points out a weak KDF of [connection]: after a sign-in always, otherwise only the first time in this IDE session; never
     * when the user turned the notice off for the connection. [kdf] reads the settings (prelogin); a failure is ignored, it is
     * only a reminder.
     */
    fun check(connection: SecretConnection, account: String, afterSignIn: Boolean, kdf: () -> BitwardenCrypto.Kdf) {
        if (!checked.add(connection.id) && !afterSignIn) return
        if (isOff(connection.id)) return
        val settings = try {
            kdf()
        } catch (e: ProcessCanceledException) {
            throw e
        } catch (_: Exception) {
            return
        }
        if (settings.isWeak) notifier(connection, account, settings)
    }

    fun isOff(connectionId: String): Boolean = connectionId in SecretsAppSettings.getInstance().state.bitwardenKdfNoticeOff

    /** *Don't ask again for this connection*. */
    fun turnOff(connectionId: String) {
        val state = SecretsAppSettings.getInstance().state
        if (connectionId !in state.bitwardenKdfNoticeOff) {
            state.bitwardenKdfNoticeOff = (state.bitwardenKdfNoticeOff + connectionId).toMutableList()
        }
    }

    /** Forgets which connections were checked in this IDE session (all when null); for sign-out and tests. */
    fun forget(connectionId: String?) {
        if (connectionId == null) checked.clear() else checked.remove(connectionId)
    }

    private fun notify(connection: SecretConnection, account: String, kdf: BitwardenCrypto.Kdf) {
        val project = ProjectManager.getInstance().openProjects.firstOrNull { !it.isDisposed }
        SecretsNotifications.info(
            project,
            SecretsBundle.message("bitwarden.kdf.notice.title"),
            SecretsBundle.message("bitwarden.kdf.notice.content", account, connection.name, kdf.iterations),
            listOf(
                SecretsBundle.message("bitwarden.kdf.notice.upgrade") to { upgrade(project, connection) },
                SecretsBundle.message("bitwarden.kdf.notice.never") to { turnOff(connection.id) },
            ),
        )
    }

    /** **Upgrade security…**: in the background with a progress indicator; the dialogs it needs are modal on the EDT. */
    fun upgrade(project: Project?, connection: SecretConnection) {
        object : Task.Backgroundable(project, SecretsBundle.message("bitwarden.kdf.upgrade.task"), true) {
            override fun run(indicator: ProgressIndicator) {
                try {
                    val client = SecretsService.getInstance().client(connection) as? BitwardenClient
                        ?: throw SecretProviderException(Kind.CONFIGURATION, "'${connection.name}' is not a Bitwarden connection")
                    val account = client.upgradeKdf(IdeSignInInteraction(project, indicator))
                    SecretsService.getInstance().invalidate(connection.id)
                    SecretsNotifications.info(project, SecretsBundle.message("bitwarden.kdf.notice.title"), SecretsBundle.message("bitwarden.kdf.upgrade.done", account))
                } catch (e: SecretProviderException) {
                    if (e.kind != Kind.CANCELLED) SecretsNotifications.error(project, SecretsBundle.message("bitwarden.kdf.upgrade.failed"), e.message.orEmpty())
                }
            }
        }.queue()
    }
}
