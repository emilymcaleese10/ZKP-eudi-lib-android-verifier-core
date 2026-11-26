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

import android.content.Context
import com.android.identity.android.mdoc.deviceretrieval.VerificationHelper
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.transfer.TransferConfig
import eu.europa.ec.eudi.verifier.core.transfer.TransferManagerImpl
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Drives a real [TransferManagerImpl] with only the transport layer ([VerificationHelper], which
 * talks BLE/NFC to the wallet) replaced by a mock.
 *
 * Everything above the transport runs for real: request encoding (Multipaz DeviceRequestGenerator),
 * response parsing and signature/digest checks (Multipaz DeviceResponseParser), event delivery and
 * session clean-up. Those are exactly the parts a Multipaz upgrade can break.
 *
 * Typical use:
 * ```
 * val harness = TransferHarness(sessionTranscript, logger)
 * harness.engage()                         // as if the wallet's QR was scanned
 * harness.manager.sendRequest(request)     // real request encoding
 * harness.deliverResponse(responseBytes)   // as if the wallet answered over BLE
 * ```
 */
class TransferHarness(
    val sessionTranscript: ByteArray = MdocFixtures.sessionTranscript(),
    val logger: Logger = RecordingLogger(),
    val config: TransferConfig = mockk(relaxed = true) {
        every { bleUseL2CAP } returns false
        every { bleClearCache } returns false
    },
) {
    val listener = CapturingTransferListener()
    val verificationHelper: VerificationHelper = mockk(relaxed = true)

    /** Every byte array the manager handed to the transport via sendRequest. */
    val sentRequests: MutableList<ByteArray> = CopyOnWriteArrayList()

    /** Number of times the manager asked the transport to disconnect. */
    @Volatile
    var disconnectCount = 0
        private set

    private lateinit var transportListener: VerificationHelper.Listener

    val manager = TransferManagerImpl(
        context = mockk<Context>(relaxed = true),
        config = config,
        logger = logger,
        verificationHelperFactory = { _, l, _, _ ->
            transportListener = l
            verificationHelper
        }
    )

    init {
        // Same wiring as EudiVerifier.Builder.build(): Multipaz logs go to the library logger.
        MultipazLogs.routeTo(logger)
        every { verificationHelper.sessionTranscript } returns sessionTranscript
        val sent = slot<ByteArray>()
        every { verificationHelper.sendRequest(capture(sent)) } answers { sentRequests += sent.captured }
        every { verificationHelper.disconnect() } answers { disconnectCount++ }
    }

    /** Registers [listener] and starts QR engagement, so a transport session exists. */
    fun engage(qrCode: String = SAMPLE_QR) {
        manager.addListener(listener)
        manager.startQRDeviceEngagement(qrCode)
    }

    fun send(request: DeviceRequest): ByteArray {
        val before = sentRequests.size
        manager.sendRequest(request)
        check(sentRequests.size == before + 1) {
            "sendRequest did not hand any bytes to the transport (sent=${sentRequests.size}, events=${listener.history()})"
        }
        return sentRequests.last()
    }

    /** Simulates the wallet's DeviceResponse arriving over the transport. */
    fun deliverResponse(deviceResponseBytes: ByteArray) =
        transportListener.onResponseReceived(deviceResponseBytes)

    /** Exposes the transport callbacks (engagement, connect, errors) for event tests. */
    val transport: VerificationHelper.Listener get() = transportListener

    companion object {
        /** Device engagement QR used by the existing unit tests. */
        const val SAMPLE_QR =
            "mdoc:owBjMS4wAYIB2BhYS6QBAiABIVgg0Gzvq_N_tpQNvbj_qUGmRmheJa1vMKi7mMTH2XDAibgiWCAB9U176w_O7UIvb3kKk5ZbrD3UquIlrWNy_lKwRZNO4AKBgwIBowD1AfQKUFJVDpvDxE3zruZUd4NpTLg"
    }
}
