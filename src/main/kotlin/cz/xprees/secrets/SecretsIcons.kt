package cz.xprees.secrets

import com.intellij.openapi.util.IconLoader
import javax.swing.Icon

object SecretsIcons {
    /** The plugin's own key icon (deliberately not a provider's logo). */
    @JvmField
    val PROVIDER: Icon = IconLoader.getIcon("/icons/secrets.svg", SecretsIcons::class.java)

    /** Bitwarden connections: a plain shield of the plugin's own (deliberately not Bitwarden's logo). */
    @JvmField
    val BITWARDEN: Icon = IconLoader.getIcon("/icons/bitwarden.svg", SecretsIcons::class.java)

    /** Cloudflare connections: a plain cloud outline of the plugin's own (deliberately not Cloudflare's logo). */
    @JvmField
    val CLOUDFLARE: Icon = IconLoader.getIcon("/icons/cloudflare.svg", SecretsIcons::class.java)

    @JvmField
    val TOOL_WINDOW: Icon = IconLoader.getIcon("/icons/secretsToolWindow.svg", SecretsIcons::class.java)
}
