package cz.xprees.secrets.core.envspec

import com.intellij.openapi.progress.ProgressManager

/**
 * Matching with a regular expression that comes from repository text (`@type=string(matches=…)` in a `.env.schema`), which can
 * be written to backtrack for ever (`^(.*?){1,40}!`). The input is wrapped in a [CharSequence] that, every few thousand reads,
 * checks for cancellation ([ProgressManager.checkCanceled]) and a deadline: past it, [Timeout] is thrown and the caller treats the
 * value as one it could not check. `java.util.regex` reads its input only through [CharSequence.get], so a match can't outrun it.
 */
object BoundedRegex {
    /** How long one match may take. */
    const val DEFAULT_TIMEOUT_MS = 100L

    /** The match took longer than its deadline: the value could not be checked (not a mismatch). */
    class Timeout : RuntimeException("The pattern took too long to match") {
        override fun fillInStackTrace(): Throwable = this
    }

    /** [Regex.containsMatchIn] that gives up after [timeoutMs] with [Timeout], and is cancellable. */
    fun containsMatchIn(regex: Regex, input: CharSequence, timeoutMs: Long = DEFAULT_TIMEOUT_MS): Boolean =
        regex.containsMatchIn(Deadline(input, System.nanoTime() + timeoutMs * 1_000_000))

    private class Deadline(private val text: CharSequence, private val deadline: Long) : CharSequence {
        private var reads = 0

        override val length: Int get() = text.length

        override fun get(index: Int): Char {
            if (++reads and CHECK_EVERY == 0) {
                ProgressManager.checkCanceled()
                if (System.nanoTime() - deadline > 0) throw Timeout()
            }
            return text[index]
        }

        override fun subSequence(startIndex: Int, endIndex: Int): CharSequence = Deadline(text.subSequence(startIndex, endIndex), deadline)

        override fun toString(): String = text.toString()
    }

    private const val CHECK_EVERY = 0xFFF
}
