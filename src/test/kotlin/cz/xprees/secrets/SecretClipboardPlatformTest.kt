package cz.xprees.secrets

import com.intellij.openapi.ide.CopyPasteManager
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import cz.xprees.secrets.ui.SecretClipboard
import org.assertj.core.api.Assertions.assertThat
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection

/**
 * ENV-21: the IDE copies what it finds on the system clipboard into its own history (*Paste from History*), so clearing a
 * copied secret also removes it from there. The system clipboard itself needs a display, so only the history is tested.
 */
class SecretClipboardPlatformTest : BasePlatformTestCase() {
    private fun history(): List<String?> = CopyPasteManager.getInstance().allContents.map {
        runCatching { it.getTransferData(DataFlavor.stringFlavor) as? String }.getOrNull()
    }

    fun `test clearing a copied secret removes it from the IDE's clipboard history, and only it`() {
        val manager = CopyPasteManager.getInstance()
        manager.setContents(StringSelection("ordinary text"))
        manager.setContents(StringSelection("s3cr3t-value"))
        manager.setContents(StringSelection("more text"))
        manager.setContents(StringSelection("s3cr3t-value"))
        assertThat(history()).contains("s3cr3t-value", "ordinary text", "more text")

        SecretClipboard.forgetFromHistory("s3cr3t-value")

        assertThat(history()).doesNotContain("s3cr3t-value").contains("ordinary text", "more text")
    }
}
