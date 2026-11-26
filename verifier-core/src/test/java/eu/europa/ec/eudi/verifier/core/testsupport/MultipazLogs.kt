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

import eu.europa.ec.eudi.verifier.core.internal.LogPrinterImpl
import eu.europa.ec.eudi.verifier.core.logging.Logger
import org.multipaz.util.Logger as MultipazLogger

/**
 * Controls where Multipaz's own (global) logger writes during tests.
 *
 * Without a printer Multipaz writes to `android.util.Log`, which throws "Method not mocked" in JVM
 * unit tests, so a Multipaz warning could crash a test for the wrong reason. In production
 * `EudiVerifier.Builder.build()` installs the library's `LogPrinterImpl`; [routeTo] does the same.
 */
object MultipazLogs {

    /** Route Multipaz logs into [logger] through the library's own bridge, as the builder does. */
    fun routeTo(logger: Logger) {
        MultipazLogger.logPrinter = LogPrinterImpl(logger)
    }

    /** Send Multipaz logs to stdout (safe default between tests). */
    fun toStdout() {
        MultipazLogger.logPrinter = object : MultipazLogger.LogPrinter {
            override fun print(level: MultipazLogger.LogPrinter.Level, tag: String, msg: String, throwable: Throwable?) {
                println("[multipaz-log] $level $tag: $msg" + (throwable?.let { " | $it" } ?: ""))
            }
        }
    }
}
