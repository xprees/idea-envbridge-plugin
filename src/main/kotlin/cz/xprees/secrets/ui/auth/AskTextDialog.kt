package cz.xprees.secrets.ui.auth

import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBPasswordField
import com.intellij.ui.components.JBTextField
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.components.BorderLayoutPanel
import javax.swing.JComponent
import javax.swing.text.JTextComponent

/**
 * A modal prompt for one value a sign-in flow needs once: a password ([secret], in a password field whose content is
 * returned as a char array and then cleared) or a short code. Nothing typed here is stored.
 */
class AskTextDialog(project: Project?, title: String, private val prompt: String, private val secret: Boolean) : DialogWrapper(project) {
    private val field: JTextComponent = if (secret) JBPasswordField().apply { columns = 28 } else JBTextField(28)

    init {
        this.title = title
        init()
    }

    override fun createCenterPanel(): JComponent = BorderLayoutPanel().apply {
        addToTop(JBLabel(prompt).apply { border = JBUI.Borders.emptyBottom(6) })
        addToCenter(field)
    }

    override fun getPreferredFocusedComponent(): JComponent = field

    /** The password typed (clears the field); call once, after OK. */
    fun password(): CharArray {
        val field = field as JBPasswordField
        val chars = field.password
        field.text = ""
        return chars
    }

    fun text(): String = field.text.trim()
}
