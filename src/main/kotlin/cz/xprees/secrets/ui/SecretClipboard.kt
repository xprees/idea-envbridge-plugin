package cz.xprees.secrets.ui

import com.intellij.ide.CopyPasteManagerEx
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ModalityState
import com.intellij.openapi.diagnostic.logger
import com.intellij.util.concurrency.AppExecutorUtil
import cz.xprees.secrets.core.settings.SecretsAppSettings
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.awt.datatransfer.Transferable
import java.util.concurrent.TimeUnit

/**
 * Copies secrets to the system clipboard and removes them again after the configured delay, if nothing replaced them in the
 * meantime.
 *
 * The value is put on the system clipboard directly, not through the IDE's CopyPasteManager, but that alone doesn't keep it
 * out of the IDE's clipboard history (*Paste from History*): the IDE adds whatever it finds on the system clipboard when it
 * reads it, e.g. when the window gets focus. So the clear also removes every history entry holding the value
 * ([forgetFromHistory]), even when the clipboard itself was replaced meanwhile.
 *
 * Not covered: clipboard managers and the OS's own clipboard history (Windows' Win+V, macOS and Linux managers) may keep a
 * copy. They honour "concealed" hints (`ExcludeClipboardContentFromMonitorProcessing`, `org.nspasteboard.ConcealedType`,
 * `x-kde-passwordManagerHint`), but Java's AWT clipboard can only publish data flavors it maps to its own native formats, so
 * EnvBridge can't set those hints.
 */
object SecretClipboard {
    private val LOG = logger<SecretClipboard>()

    fun copy(text: String) {
        val clipboard = Toolkit.getDefaultToolkit().systemClipboard
        clipboard.setContents(StringSelection(text), null)
        val seconds = SecretsAppSettings.getInstance().state.clipboardClearSeconds.toLong()
        if (seconds <= 0) return
        AppExecutorUtil.getAppScheduledExecutorService().schedule({
            ApplicationManager.getApplication().invokeLater({
                val current = runCatching { clipboard.getData(DataFlavor.stringFlavor) as? String }.getOrNull()
                if (current == text) clipboard.setContents(StringSelection(""), null)
                forgetFromHistory(text)
            }, ModalityState.any())
        }, seconds, TimeUnit.SECONDS)
    }

    /** Removes every entry of the IDE's clipboard history whose text is [text]. On the EDT. */
    fun forgetFromHistory(text: String) {
        try {
            val manager = CopyPasteManagerEx.getInstanceEx()
            manager.allContents.filter { textOf(it) == text }.forEach(manager::removeContent)
        } catch (e: Exception) {
            LOG.warn("Could not remove a copied secret from the clipboard history", e)
        }
    }

    private fun textOf(content: Transferable): String? =
        runCatching { if (content.isDataFlavorSupported(DataFlavor.stringFlavor)) content.getTransferData(DataFlavor.stringFlavor) as? String else null }.getOrNull()
}
