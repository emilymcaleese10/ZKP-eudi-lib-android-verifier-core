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

import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.io.File
import java.time.Instant

/**
 * JUnit rule that prints a banner for each test and, when a test fails, writes a report to
 * `build/test-diagnostics/<TestClass>/<test name>.txt`.
 *
 * The report holds the Multipaz version under test, the failure, every log record from
 * [loggers], the transfer events from [listeners], and anything attached with [attach]
 * (for example CBOR diagnostics of the request or response). Comparing a report from before and
 * after an upgrade shows exactly where the behaviour changed.
 *
 * Usage:
 * ```
 * @get:Rule val diagnostics = DiagnosticsRule()
 * ...
 * diagnostics.watch(logger); diagnostics.watch(listener)
 * diagnostics.attach("response (CBOR)", MdocFixtures.diagnostics(bytes))
 * ```
 */
class DiagnosticsRule : TestWatcher() {

    private val loggers = mutableListOf<RecordingLogger>()
    private val listeners = mutableListOf<CapturingTransferListener>()
    private val attachments = linkedMapOf<String, String>()
    private var startedAt: Long = 0

    fun watch(logger: RecordingLogger) = apply { loggers += logger }
    fun watch(listener: CapturingTransferListener) = apply { listeners += listener }
    fun attach(name: String, content: String) = apply { attachments[name] = content }

    override fun starting(description: Description) {
        startedAt = System.currentTimeMillis()
        println("\n===== ${description.testClass.simpleName} > ${description.methodName} (multipaz $multipazVersion) =====")
    }

    override fun succeeded(description: Description) {
        println("----- PASSED in ${System.currentTimeMillis() - startedAt} ms")
    }

    override fun failed(e: Throwable, description: Description) {
        val report = buildString {
            appendLine("Test:     ${description.className} > ${description.methodName}")
            appendLine("Time:     ${Instant.now()}")
            appendLine("Multipaz: $multipazVersion")
            appendLine("Duration: ${System.currentTimeMillis() - startedAt} ms")
            appendLine()
            appendLine("== Failure")
            appendLine(e.stackTraceToString())
            loggers.forEachIndexed { i, logger ->
                appendLine("== Library log records${if (loggers.size > 1) " #$i" else ""}")
                appendLine(logger.dump())
                appendLine()
            }
            listeners.forEachIndexed { i, listener ->
                appendLine("== Transfer events${if (listeners.size > 1) " #$i" else ""}")
                appendLine(listener.history())
                appendLine()
            }
            attachments.forEach { (name, content) ->
                appendLine("== $name")
                appendLine(content)
                appendLine()
            }
        }
        val file = File(
            File(diagnosticsDir, description.testClass.simpleName),
            description.methodName.replace(Regex("[^A-Za-z0-9._-]+"), "_").take(150) + ".txt"
        )
        runCatching {
            file.parentFile?.mkdirs()
            file.writeText(report)
            println("----- FAILED; diagnostics written to ${file.absolutePath}")
        }.onFailure {
            println("----- FAILED; could not write diagnostics (${it.message}). Report follows:\n$report")
        }
    }

    companion object {
        val multipazVersion: String =
            System.getProperty("verifier.test.multipazVersion") ?: "unknown (run through Gradle)"

        private val diagnosticsDir: File =
            File(System.getProperty("verifier.test.diagnosticsDir") ?: "build/test-diagnostics")
    }
}
