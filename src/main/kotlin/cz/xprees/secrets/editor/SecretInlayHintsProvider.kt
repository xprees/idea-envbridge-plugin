package cz.xprees.secrets.editor

import com.intellij.codeInsight.hints.declarative.InlayActionData
import com.intellij.codeInsight.hints.declarative.StringInlayActionPayload
import cz.xprees.secrets.SecretsBundle
import cz.xprees.secrets.ui.toolwindow.SecretLocation

import com.intellij.codeInsight.hints.declarative.HintFormat
import com.intellij.codeInsight.hints.declarative.InlayHintsCollector
import com.intellij.codeInsight.hints.declarative.InlayHintsProvider
import com.intellij.codeInsight.hints.declarative.InlayPayload
import com.intellij.codeInsight.hints.declarative.InlayTreeSink
import com.intellij.codeInsight.hints.declarative.InlineInlayPosition
import com.intellij.codeInsight.hints.declarative.OwnBypassCollector
import com.intellij.openapi.editor.Editor
import com.intellij.psi.PsiFile
import cz.xprees.secrets.core.model.SecretValue
import cz.xprees.secrets.core.resolve.EnvReferences
import cz.xprees.secrets.core.resolve.KeysIndex

/**
 * A masked hint after each secret: `dev ••••••` (the environment the value comes from). The value itself never appears;
 * a click opens the secret in the Secrets tool window, the right-click menu previews the value on demand. Toggle in Settings › Editor › Inlay Hints.
 */
class SecretInlayHintsProvider : InlayHintsProvider {
    override fun createCollector(file: PsiFile, editor: Editor): InlayHintsCollector? {
        val snapshot = KeysIndex.getInstance(file.project).current() ?: return null
        return object : OwnBypassCollector {
            override fun collectHintsForFile(file: PsiFile, sink: InlayTreeSink) {
                // In .env files a reference (or binding comment) stands for a value, so it gets the shadow value too
                val dotEnv = DotEnvLines.isDotEnv(file.name)
                for (written in EditorReferences.of(file)) {
                    // Elsewhere references show their own target already; hint the code that reads variables
                    if (written.kind == EnvReferences.Kind.REFERENCE && !dotEnv) continue
                    val resolved = EditorReferences.resolve(file.project, written, snapshot) ?: continue
                    if (resolved.info == null) continue
                    // As the index names its target (a Vault full path under an environment layout: its environment and folder)
                    val found = resolved.found
                    // Environment, and the folder when it isn't the root, so same-named keys of two folders can't be mixed up
                    val folder = found.reference?.path?.let(cz.xprees.secrets.core.model.SecretScope::normalizePath) ?: "/"
                    val environment = (found.reference?.environment ?: snapshot.boundEnvironment) + if (folder == "/") "" else ":$folder"
                    // A click opens the secret in the Secrets tool window
                    val click = SecretLocation.of(file.project, found.name, found.reference)
                        ?.let { InlayActionData(StringInlayActionPayload(it.encode()), ShowSecretInToolWindow.HANDLER_ID) }
                    // The right-click menu (Preview Value, Copy Value) reads which secret the hint is for; names only, never the value
                    val secret = InlayPayload(SecretInlayMenu.PAYLOAD, StringInlayActionPayload(SecretInlayMenu.encode(found.name, found.reference?.environment, folder)))
                    sink.addPresentation(InlineInlayPosition(found.end, true), listOf(secret), SecretsBundle.message("inlay.click.tooltip"), HintFormat.default) {
                        text("$environment ${SecretValue.MASK}", click)
                    }
                }
            }
        }
    }
}
