package cz.xprees.secrets.ui.auth

import com.intellij.ide.BrowserUtil
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.MessageDialogBuilder
import cz.xprees.secrets.core.provider.SignInInteraction

/**
 * A sign-in flow's link to the IDE while it runs under [indicator]: the system browser, the progress text, cancellation, and
 * modal questions ([ChooseItemDialog], [AskTextDialog], OK / Cancel confirmations), shown on the EDT in the indicator's
 * modality while the flow's thread waits.
 */
class IdeSignInInteraction(private val project: Project?, private val indicator: ProgressIndicator) : SignInInteraction {
    override fun openBrowser(url: String) = BrowserUtil.browse(url)

    override fun isCancelled() = indicator.isCanceled

    override fun status(text: String) {
        indicator.text = text
    }

    override val canChoose: Boolean get() = true

    override fun <T : Any> choose(title: String, items: List<T>, text: (T) -> String, selected: T?): T? {
        var chosen: T? = null
        val ask = Runnable {
            val dialog = ChooseItemDialog(project, title, items, text, selected)
            if (dialog.showAndGet()) chosen = dialog.chosen
        }
        val app = ApplicationManager.getApplication()
        if (app.isDispatchThread) ask.run() else app.invokeAndWait(ask, indicator.modalityState)
        return chosen
    }

    override fun askPassword(title: String, prompt: String): CharArray? = ask(title, prompt, secret = true) { it.password() }

    override fun askText(title: String, prompt: String): String? = ask(title, prompt, secret = false) { it.text().takeIf(String::isNotEmpty) }

    override fun confirm(title: String, message: String, confirmText: String): Boolean {
        var agreed = false
        val ask = Runnable {
            agreed = MessageDialogBuilder.okCancel(title, message).yesText(confirmText).asWarning().ask(project)
        }
        val app = ApplicationManager.getApplication()
        if (app.isDispatchThread) ask.run() else app.invokeAndWait(ask, indicator.modalityState)
        return agreed
    }

    /** Shows [AskTextDialog] on the EDT in the indicator's modality while the flow's thread waits; null when cancelled. */
    private fun <T> ask(title: String, prompt: String, secret: Boolean, read: (AskTextDialog) -> T?): T? {
        var answer: T? = null
        val ask = Runnable {
            val dialog = AskTextDialog(project, title, prompt, secret)
            if (dialog.showAndGet()) answer = read(dialog)
        }
        val app = ApplicationManager.getApplication()
        if (app.isDispatchThread) ask.run() else app.invokeAndWait(ask, indicator.modalityState)
        return answer
    }
}
