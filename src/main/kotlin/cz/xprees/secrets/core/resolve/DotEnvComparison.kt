package cz.xprees.secrets.core.resolve

import cz.xprees.secrets.core.reference.SecretReference

/**
 * *Compare .env Files*: which keys each `.env*` file of a directory defines, and whether as a reference (or binding) or as a
 * plaintext value. Plaintext values are never part of the result, only that there is one; references are, as written.
 */
object DotEnvComparison {
    enum class State { PLAINTEXT, REFERENCE, EMPTY, MISSING }

    /** One file's take on one key: [reference] is the reference text for [State.REFERENCE], null otherwise. */
    data class Cell(val state: State, val reference: String? = null)

    data class Column(val fileName: String, val template: Boolean)

    data class Row(val key: String, val cells: List<Cell>) {
        /** Missing from some file (a template too: it is out of date), or a reference in one file and plaintext in another. */
        val differs: Boolean
            get() {
                val states = cells.map { it.state }.toSet()
                return State.MISSING in states || (State.REFERENCE in states && State.PLAINTEXT in states)
            }
    }

    data class Table(val columns: List<Column>, val rows: List<Row>) {
        val differing: List<Row> get() = rows.filter { it.differs }
    }

    /** `.env`, `.env.local`, `.env.production`, `app.env`, … (the same files the editor support handles). */
    fun isEnvFile(fileName: String): Boolean = fileName == ".env" || fileName.startsWith(".env.") || fileName.endsWith(".env")

    /**
     * A file without an environment's own values, marked and listed last: a template ([DotEnvTemplates.isTemplate]: `.env.example`,
     * `.env.sample`, `.env.template`, `.env.dist`, …) or a defaults file ([DotEnvTemplates.isDefaults]: `.env.schema`, `.env.defaults`).
     */
    fun isTemplate(fileName: String): Boolean =
        isEnvFile(fileName) && (DotEnvTemplates.isTemplate(fileName) || DotEnvTemplates.isDefaults(fileName))

    /** [fileNames] as columns: `.env` first, then `.env.local`, the other files by name, and templates last. */
    fun order(fileNames: Collection<String>): List<String> = fileNames.distinct().sortedWith(
        compareBy<String> { isTemplate(it) }
            .thenBy { if (it == ".env") 0 else if (it == ".env.local") 1 else 2 }
            .thenBy { it },
    )

    /**
     * Compares [files] (name → text). [schemes] are the reference schemes of the installed providers (binding comments use them);
     * [isReference] says whether a value is a reference, by default one of [schemes]. Keys are sorted.
     */
    fun compare(
        files: Map<String, String>,
        schemes: Collection<String>,
        isReference: (String) -> Boolean = { value -> schemes.any { SecretReference.looksLikeReference(value, it) } },
    ): Table {
        val names = order(files.keys)
        val parsed = names.map { DotEnv.parse(files.getValue(it), schemes) }
        val keys = parsed.flatMap { it.keys }.distinct().sorted()
        val rows = keys.map { key ->
            Row(
                key,
                parsed.map { values ->
                    val value = values[key]
                    when {
                        value == null -> Cell(State.MISSING)
                        value.isBlank() -> Cell(State.EMPTY)
                        isReference(value) -> Cell(State.REFERENCE, value.trim())
                        else -> Cell(State.PLAINTEXT)
                    }
                },
            )
        }
        return Table(names.map { Column(it, isTemplate(it)) }, rows)
    }
}
