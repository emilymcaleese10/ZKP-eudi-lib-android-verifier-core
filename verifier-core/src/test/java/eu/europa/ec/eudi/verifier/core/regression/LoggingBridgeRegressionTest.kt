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
package eu.europa.ec.eudi.verifier.core.regression

import android.content.Context
import android.util.Log
import eu.europa.ec.eudi.verifier.core.EudiVerifier
import eu.europa.ec.eudi.verifier.core.EudiVerifierConfig
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.logging.LoggerImpl
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import io.mockk.verify
import org.junit.Rule
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import org.multipaz.util.Logger as MultipazLogger

/**
 * Logging is the main debugging tool once the verifier runs on a phone, so its behaviour is pinned:
 *
 * 1. Bridge: `EudiVerifier.Builder.build()` installs `LogPrinterImpl`, so Multipaz's internal logs
 *    (parser warnings, trust-manager errors) reach the library [Logger] with mapped levels.
 * 2. Default logger: [LoggerImpl] filters by `EudiVerifierConfig.logLevel` and splits long
 *    messages into `logSizeLimit` chunks for logcat.
 *
 * Upgrade risk: Multipaz 0.101 changes `Logger.isDebugEnabled` from `true` to `false`, which
 * silently drops Multipaz's debug logs. The debug-bridge test fails in that case, and its message
 * says what to change.
 */
class LoggingBridgeRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }

    @BeforeTest
    fun setUp() {
        MultipazLogs.toStdout()
    }

    @AfterTest
    fun tearDown() {
        MultipazLogs.toStdout()
        unmockkStatic(Log::class)
    }

    private fun buildVerifier(config: EudiVerifierConfig = EudiVerifierConfig { configureLogging(Logger.LEVEL_DEBUG) }) =
        // Qualified: inside the builder lambda a bare `logger` is Builder.logger (null).
        EudiVerifier(mockk<Context>(relaxed = true), config) { withLogger(this@LoggingBridgeRegressionTest.logger) }

    // ---- Multipaz → library logger bridge ----

    @Test
    fun `builder routes Multipaz info, warning and error logs to the library logger`() {
        buildVerifier()
        val boom = IllegalStateException("boom")

        MultipazLogger.i("MpzTag", "info message")
        MultipazLogger.w("MpzTag", "warning message")
        MultipazLogger.e("MpzTag", "error message", boom)

        val byMessage = logger.records.associateBy { it.message }
        assertEquals(Logger.LEVEL_INFO, byMessage.getValue("info message").level)
        assertEquals(Logger.LEVEL_INFO, byMessage.getValue("warning message").level, "WARNING maps to INFO")
        assertEquals(Logger.LEVEL_ERROR, byMessage.getValue("error message").level)
        assertSame(boom, byMessage.getValue("error message").thrown)
        assertTrue(logger.records.all { it.sourceClassName == "MpzTag" }, "Multipaz tag becomes sourceClassName")
    }

    @Test
    fun `builder routes Multipaz debug logs to the library logger`() {
        buildVerifier()
        MultipazLogger.d("MpzTag", "debug message")
        assertTrue(
            logger.hasMessage(Logger.LEVEL_DEBUG, "MpzTag", "debug message"),
            "Multipaz debug logs did not reach the library logger. Multipaz 0.101 turns them off by default " +
                    "(org.multipaz.util.Logger.isDebugEnabled = false). To keep them, set it from the configured log level " +
                    "in EudiVerifier.Builder.build(). Multipaz.isDebugEnabled is now ${MultipazLogger.isDebugEnabled}."
        )
    }

    @Test
    fun `builder uses the default logger when none is given`() {
        val verifier = EudiVerifier(mockk<Context>(relaxed = true), EudiVerifierConfig { configureLogging(Logger.LEVEL_ERROR, 500) })
        val default = assertIs<LoggerImpl>(verifier.logger)
        assertEquals(Logger.LEVEL_ERROR, default.logLevel)
    }

    @Test
    fun `builder uses the given logger`() {
        assertSame(logger, buildVerifier().logger)
    }

    // ---- default LoggerImpl (writes to android.util.Log) ----

    private fun mockAndroidLog() {
        mockkStatic(Log::class)
        every { Log.d(any(), any()) } returns 0
        every { Log.i(any(), any()) } returns 0
        every { Log.e(any(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0
    }

    @Test
    fun `default logger at INFO drops debug and keeps info and error`() {
        mockAndroidLog()
        val impl = Logger(EudiVerifierConfig { configureLogging(Logger.LEVEL_INFO) })
        impl.log(Logger.Record(level = Logger.LEVEL_DEBUG, message = "d", sourceClassName = "T"))
        impl.log(Logger.Record(level = Logger.LEVEL_INFO, message = "i", sourceClassName = "T"))
        impl.log(Logger.Record(level = Logger.LEVEL_ERROR, message = "e", sourceClassName = "T"))

        verify(exactly = 0) { Log.d(any(), any()) }
        verify(exactly = 1) { Log.i("T", "i") }
        verify(exactly = 1) { Log.e("T", "e") }
    }

    @Test
    fun `default logger at OFF writes nothing`() {
        mockAndroidLog()
        val impl = Logger(EudiVerifierConfig { configureLogging(Logger.OFF) })
        impl.log(Logger.Record(level = Logger.LEVEL_ERROR, message = "e", sourceClassName = "T"))
        verify(exactly = 0) { Log.e(any(), any()) }
        verify(exactly = 0) { Log.e(any(), any(), any()) }
    }

    @Test
    fun `default logger splits long messages and attaches the throwable to the first chunk`() {
        mockAndroidLog()
        val impl = Logger(EudiVerifierConfig { configureLogging(Logger.LEVEL_DEBUG, sizeLimit = 10) })
        val boom = RuntimeException("boom")
        impl.log(Logger.Record(level = Logger.LEVEL_ERROR, message = "0123456789abcdefghij-tail", thrown = boom, sourceClassName = "T"))

        verify(exactly = 1) { Log.e("T", "0123456789", boom) }
        verify(exactly = 1) { Log.e("T", "abcdefghij") }
        verify(exactly = 1) { Log.e("T", "-tail") }
    }
}
