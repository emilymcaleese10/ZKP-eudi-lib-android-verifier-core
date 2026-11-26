/*
 * Copyright (c) 2025 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.verifier.core.testsupport

import eu.europa.ec.eudi.verifier.core.logging.Logger
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A [Logger] that keeps every record, so tests can check what the library logged.
 *
 * Records are also echoed to stdout as `[verifier-log] LEVEL tag: message` so they show up in the
 * Gradle test report next to the test that produced them. Long messages (for example CBOR dumps)
 * are shortened on stdout; the full text stays in [records] and in failure reports.
 */
class RecordingLogger(private val echo: Boolean = true) : Logger {

    val records: MutableList<Logger.Record> = CopyOnWriteArrayList()

    override fun log(record: Logger.Record) {
        records += record
        if (echo) {
            val msg = record.message.let { if (it.length > ECHO_LIMIT) it.take(ECHO_LIMIT) + "… (${it.length} chars)" else it }
            println("[verifier-log] ${levelName(record.level)} ${record.sourceClassName}: $msg" +
                    (record.thrown?.let { " | thrown=${it::class.qualifiedName}: ${it.message}" } ?: ""))
        }
    }

    fun messages(level: Int? = null, tag: String? = null): List<String> =
        records.filter { (level == null || it.level == level) && (tag == null || it.sourceClassName == tag) }
            .map { it.message }

    fun hasMessage(level: Int? = null, tag: String? = null, containing: String): Boolean =
        messages(level, tag).any { it.contains(containing) }

    fun clear() = records.clear()

    /** Every record, untruncated, for failure reports. */
    fun dump(): String = if (records.isEmpty()) "(no log records)" else records.joinToString("\n") { r ->
        "${r.instant} ${levelName(r.level)} ${r.sourceClassName}: ${r.message}" +
                (r.thrown?.let { "\n    thrown: ${it.stackTraceToString().prependIndent("    ")}" } ?: "")
    }

    companion object {
        private const val ECHO_LIMIT = 300

        fun levelName(level: Int): String = when (level) {
            Logger.LEVEL_ERROR -> "ERROR"
            Logger.LEVEL_INFO -> "INFO "
            Logger.LEVEL_DEBUG -> "DEBUG"
            Logger.OFF -> "OFF  "
            else -> "L$level"
        }
    }
}
