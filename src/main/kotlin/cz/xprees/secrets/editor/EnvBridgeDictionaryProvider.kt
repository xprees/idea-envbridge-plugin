package cz.xprees.secrets.editor

import com.intellij.spellchecker.BundledDictionaryProvider

/** The words of [DICTIONARY] (varlock, envspec, Infisical, OpenBao, Doppler…) aren't reported as typos. Loaded only with the spellchecker. */
class EnvBridgeDictionaryProvider : BundledDictionaryProvider {
    override fun getBundledDictionaries(): Array<String> = arrayOf(DICTIONARY)

    companion object {
        const val DICTIONARY = "/spellchecker/envbridge.dic"
    }
}
