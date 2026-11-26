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

import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import io.mockk.verify
import org.junit.Rule
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethodBle
import org.multipaz.util.UUID
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Device engagement and connection events, using real Multipaz connection-method objects and the
 * real `MdocConnectionMethod.disambiguate` (only the BLE transport is mocked).
 *
 * This is the "scan the wallet QR, then connect over BLE" step of the in-person flow. A change
 * here shows up on the phones as "connecting..." that never finishes.
 */
class EngagementRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }
    private val harness = TransferHarness(logger = logger).also { diagnostics.watch(it.listener) }

    @AfterTest
    fun tearDown() = MultipazLogs.toStdout()

    @Test
    fun `QR engagement hands the QR code to the transport`() {
        harness.engage()
        verify { harness.verificationHelper.setDeviceEngagementFromQrCode(TransferHarness.SAMPLE_QR) }
        assertTrue(logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "QR Engagement Request"), logger.dump())
    }

    @Test
    fun `dual-mode BLE engagement connects using central client mode first`() {
        val peripheralUuid = UUID.randomUUID()
        val centralUuid = UUID.randomUUID()
        harness.engage()

        harness.transport.onDeviceEngagementReceived(
            listOf(
                MdocConnectionMethodBle(
                    supportsPeripheralServerMode = true,
                    supportsCentralClientMode = true,
                    peripheralServerModeUuid = peripheralUuid,
                    centralClientModeUuid = centralUuid,
                )
            )
        )

        harness.listener.await<TransferEvent.Connecting>()
        verify(exactly = 1) {
            harness.verificationHelper.connect(
                MdocConnectionMethodBle(
                    supportsPeripheralServerMode = false,
                    supportsCentralClientMode = true,
                    peripheralServerModeUuid = null,
                    centralClientModeUuid = centralUuid,
                )
            )
        }
    }

    @Test
    fun `single-mode BLE engagement connects with that method unchanged`() {
        val uuid = UUID.randomUUID()
        val method = MdocConnectionMethodBle(
            supportsPeripheralServerMode = true,
            supportsCentralClientMode = false,
            peripheralServerModeUuid = uuid,
            centralClientModeUuid = null,
        )
        harness.engage()
        harness.transport.onDeviceEngagementReceived(listOf(method))
        verify(exactly = 1) { harness.verificationHelper.connect(method) }
    }

    @Test
    fun `engagement without connection methods reports an error and closes the session`() {
        harness.engage()
        harness.transport.onDeviceEngagementReceived(emptyList())

        val error = harness.listener.await<TransferEvent.Error>()
        assertIs<IllegalStateException>(error.error)
        assertEquals("No mdoc connection method selected", error.error.message)
        assertTrue(harness.disconnectCount >= 1)
        verify(exactly = 0) { harness.verificationHelper.connect(any()) }
    }

    @Test
    fun `connection lifecycle events are forwarded in order`() {
        harness.engage()
        harness.transport.onDeviceConnected()
        harness.transport.onDeviceDisconnected(false)
        assertEquals(listOf(TransferEvent.Connected, TransferEvent.Disconnected), harness.listener.events.toList())
    }

    @Test
    fun `transport error is forwarded, logged and closes the session`() {
        harness.engage()
        val bleFailure = RuntimeException("BLE GATT error 133")
        harness.transport.onError(bleFailure)

        val event = harness.listener.await<TransferEvent.Error>()
        assertEquals(bleFailure, event.error)
        assertTrue(harness.disconnectCount >= 1)
        assertTrue(logger.hasMessage(Logger.LEVEL_ERROR, "TransferManager", "BLE GATT error 133"), logger.dump())
    }
}
