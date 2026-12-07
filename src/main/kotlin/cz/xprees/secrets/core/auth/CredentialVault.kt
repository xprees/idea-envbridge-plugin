package cz.xprees.secrets.core.auth

import com.intellij.credentialStore.CredentialAttributes
import com.intellij.credentialStore.Credentials
import com.intellij.credentialStore.generateServiceName
import com.intellij.ide.passwordSafe.PasswordSafe

/**
 * The only place credentials are kept: the IDE's credential store (system keychain, KeePass or the master-password protected
 * store, as configured in Settings › Appearance & Behavior › System Settings › Passwords). Nothing here ever goes to XML
 * settings, logs or caches.
 *
 * Entries are named `Secrets for Infisical — <connection id>/<slot>` (the plugin's former name, kept so stored credentials
 * survive the rename to EnvBridge). Access may block (the keychain can ask the user), so
 * call it off the EDT.
 */
object CredentialVault {
    private const val SUBSYSTEM = "Secrets for Infisical"

    /** The session (tokens) of a connection. */
    const val SLOT_SESSION = "session"

    /**
     * Set by Sign Out on connections whose stored secret could sign in again by itself (Vault token / AppRole / userpass /
     * LDAP, Infisical machine identity): while it is set the connection counts as signed out and nothing signs in in the
     * background. Only an explicit Sign In clears it; the stored secret stays, so signing in again needs no retyping.
     */
    const val SLOT_SIGNED_OUT = "signed-out"

    /** A secret option of an auth method (OAuth client secret, machine identity client secret, …). */
    fun secretOptionSlot(key: String) = "option.$key"

    fun isSignedOut(connectionId: String): Boolean = get(connectionId, SLOT_SIGNED_OUT) != null

    fun setSignedOut(connectionId: String, signedOut: Boolean) = set(connectionId, SLOT_SIGNED_OUT, if (signedOut) "true" else null)

    private fun attributes(connectionId: String, slot: String) =
        CredentialAttributes(generateServiceName(SUBSYSTEM, "$connectionId/$slot"))

    fun get(connectionId: String, slot: String): String? =
        PasswordSafe.instance.get(attributes(connectionId, slot))?.getPasswordAsString()?.takeIf { it.isNotEmpty() }

    fun set(connectionId: String, slot: String, value: String?) {
        PasswordSafe.instance.set(attributes(connectionId, slot), value?.takeIf { it.isNotEmpty() }?.let { Credentials(slot, it) })
    }

    fun remove(connectionId: String, slot: String) = set(connectionId, slot, null)

    /** Forgets everything stored for a connection (when it is deleted). */
    fun removeAll(connectionId: String, secretOptionKeys: Collection<String>) {
        remove(connectionId, SLOT_SESSION)
        remove(connectionId, SLOT_SIGNED_OUT)
        secretOptionKeys.forEach { remove(connectionId, secretOptionSlot(it)) }
    }
}
