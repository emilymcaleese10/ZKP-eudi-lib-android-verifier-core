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
package eu.europa.ec.eudi.verifier.core.transfer

import android.app.Activity
import android.content.Context
import android.nfc.NfcAdapter
import android.os.Build
import androidx.core.content.ContextCompat
import com.android.identity.android.mdoc.deviceretrieval.VerificationHelper
import com.android.identity.android.mdoc.transport.DataTransportOptions
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.logging.d
import eu.europa.ec.eudi.verifier.core.logging.e
import eu.europa.ec.eudi.verifier.core.logging.i
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.request.DeviceRequestEncoder
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.zkp.ZkProofVerifier
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.response.DeviceResponseParser
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.trustmanagement.TrustManagerInterface
import java.util.concurrent.Executor

class TransferManagerImpl(
    private val context: Context,
    private val config: TransferConfig,
    var logger: Logger? = null,
    private val verificationHelperFactory: (Context, VerificationHelper.Listener, Executor, DataTransportOptions) -> VerificationHelper = { ctx, listener, executor, options ->
        VerificationHelper.Builder(ctx, listener, executor)
            .setDataTransportOptions(options)
            .build()
    },
    /** Checks the issuer certificate of ZK proofs. Null: ZK results report issuerTrusted = false. */
    private val trustManager: TrustManagerInterface? = null,
    /** Where ZK proofs are verified. Proof verification is heavy, so never the main thread. */
    zkDispatcher: CoroutineDispatcher = Dispatchers.Default,
    /** Where the ZK ResponseReceived event is delivered. Null: the context's main executor. */
    private val zkEventExecutor: Executor? = null,
) : TransferManager {

    private val zkScope = CoroutineScope(SupervisorJob() + zkDispatcher)

    private var transferEventListener : TransferEvent.Listener? = null

    private var verificationHelper: VerificationHelper? = null

    private val responseListener = object : VerificationHelper.Listener {

        override fun onDeviceConnected() {
            logger?.d(TAG, "Connection Established")
            transferEventListener?.onEvent(TransferEvent.Connected)
        }

        override fun onDeviceDisconnected(transportSpecificTermination: Boolean) {
            logger?.d(TAG, "Device Disconnected")
            transferEventListener?.onEvent(TransferEvent.Disconnected)
        }

        override fun onDeviceEngagementReceived(connectionMethods: List<MdocConnectionMethod>) {
            logger?.d(TAG, "Device Engagement Received")

            transferEventListener?.onEvent(TransferEvent.Connecting)

            val availableMdocConnectionMethods = MdocConnectionMethod.disambiguate(
                connectionMethods,
                MdocRole.MDOC_READER
            )

            if (availableMdocConnectionMethods.isNotEmpty()) {
                verificationHelper?.connect(availableMdocConnectionMethods.first())
            } else {
                onError(IllegalStateException("No mdoc connection method selected"))
                logger?.e(TAG, "No mdoc connection method selected")
            }
        }

        override fun onError(error: Throwable) {
            logger?.e(TAG, "Error: ${error.message}", error)
            transferEventListener?.onEvent(TransferEvent.Error(error))
            stopSession()
        }

        override fun onMoveIntoNfcField() {
            logger?.d(TAG, "Not implemented yet")
        }

        override fun onReaderEngagementReady(readerEngagement: ByteArray) {
            logger?.d(TAG, "Not implemented yet")
        }

        override fun onResponseReceived(deviceResponseBytes: ByteArray) {

            verificationHelper?.let { verification ->
                try {
                    // Multipaz 0.101: the reader key is passed as an AsymmetricKey (it is only
                    // used for MAC device authentication) and parse() is a suspend function.
                    // runBlocking keeps the previous synchronous behaviour: the event below is
                    // delivered before stopSession() detaches the listener.
                    val parser = DeviceResponseParser(deviceResponseBytes, verification.sessionTranscript)
                        .setEphemeralReaderKey(AsymmetricKey.anonymous(verification.eReaderKey))
                    val parsed = runBlocking { parser.parse() }
                    logger?.d(TAG, "ResponseReceived ${Cbor.toDiagnostics(deviceResponseBytes)}")
                    if (parsed.zkDocuments.isEmpty()) {
                        // Normal mdoc route: unchanged, delivered synchronously before stopSession().
                        transferEventListener?.onEvent(
                            TransferEvent.ResponseReceived(DeviceResponse(parsed, deviceResponseBytes))
                        )
                    } else {
                        verifyZkResponse(parsed, deviceResponseBytes, verification.sessionTranscript)
                    }
                } catch (e: Exception) {
                    onError(e)
                }
            }

            stopSession()
        }
    }

    /**
     * Registers a listener to receive transfer events.
     * @param listener The listener to add.
     */
    override fun addListener(listener: TransferEvent.Listener) {
        transferEventListener = listener
    }

    /**
     * Unregisters a listener from receiving transfer events.
     * @param listener The listener to remove.
     */
    override fun removeListener(listener: TransferEvent.Listener) {
        transferEventListener = null
    }

    /**
     * Starts device engagement using a QR code.
     * @param qrCode The QR code string.
     * If the QR code is invalid, the error will be reported via the [TransferEvent.Error] callback.
     */
    override fun startQRDeviceEngagement(qrCode: String) {
        logger?.d(TAG, "QR Engagement Request: $qrCode")

        val options = DataTransportOptions.Builder()
            .setBleUseL2CAP(config.bleUseL2CAP)
            .setBleClearCache(config.bleClearCache)
            .build()

        verificationHelper = verificationHelperFactory(
            context,
            responseListener,
            context.mainExecutor(),
            options
        )

        verificationHelper?.setDeviceEngagementFromQrCode(qrCode)
    }

    override fun enableNFCDeviceEngagement(nfcAdapter: NfcAdapter, activity: Activity) {
        logger?.d(TAG, "Not implemented yet")
    }

    override fun disableNFCDeviceEngagement() {
        logger?.d(TAG, "Not implemented yet")
    }

    override fun sendRequest(request: DeviceRequest) {
        logger?.d(TAG, "About to send Document Request")
        verificationHelper?.let { verification ->
            // Non-ZK requests keep the previous bytes; ZK requests use the new Multipaz format
            // the wallet accepts (see DeviceRequestEncoder). runBlocking keeps sendRequest synchronous.
            val wantsZk = request.docRequests.any { it.zkProof != null }
            // Only read zkConfig when a proof is requested, so the non-ZK path touches nothing new.
            val zkConfig = if (wantsZk) config.zkConfig else null
            val deviceRequestBytes = try {
                runBlocking { DeviceRequestEncoder.encode(request, verification.sessionTranscript, zkConfig) }
            } catch (e: IllegalStateException) {
                logger?.e(TAG, "Cannot build request: ${e.message}", e)
                transferEventListener?.onEvent(TransferEvent.Error(e))
                return
            }
            if (wantsZk) {
                val specs = zkConfig?.zkSystemRepository?.getAllZkSystemSpecs().orEmpty()
                logger?.i(ZKP_TAG, "ZK request: docTypes=${request.docRequests.filter { it.zkProof != null }.map { it.docType }}, " +
                    "required=${request.docRequests.mapNotNull { it.zkProof?.required }}, specs=${specs.map { it.id }}")
            }
            logger?.d(TAG, "Request Doc ${Cbor.toDiagnostics(deviceRequestBytes)}")
            verification.sendRequest(deviceRequestBytes)
            transferEventListener?.onEvent(TransferEvent.RequestSent)
        }
    }

    override fun stopSession() {
        logger?.d(TAG, "Terminating current session")
        verificationHelper?.disconnect()
        verificationHelper = null
        transferEventListener = null
    }

    /**
     * ZK route: verifies every ZK document off the main thread and delivers one
     * [TransferEvent.ResponseReceived] (or [TransferEvent.Error]) on [zkEventExecutor].
     * The listener and session transcript are captured first, because the caller runs
     * stopSession() right after this returns, which clears both.
     */
    private fun verifyZkResponse(
        parsed: DeviceResponseParser.DeviceResponse,
        deviceResponseBytes: ByteArray,
        sessionTranscriptBytes: ByteArray,
    ) {
        val listener = transferEventListener
        val zkConfig = config.zkConfig
        if (zkConfig == null) {
            listener?.onEvent(TransferEvent.Error(IllegalStateException("Response contains ZK proofs but ZK is not configured")))
            return
        }
        val executor = zkEventExecutor ?: context.mainExecutor()
        val verifier = ZkProofVerifier(zkConfig, trustManager)
        val sessionTranscript = Cbor.decode(sessionTranscriptBytes)
        logger?.i(ZKP_TAG, "ZK response: ${parsed.zkDocuments.size} ZK document(s), ${parsed.documents.size} full document(s); verifying")
        zkScope.launch {
            val event = try {
                val results = parsed.zkDocuments.map { zkDocument ->
                    val started = System.nanoTime()
                    verifier.verify(zkDocument, sessionTranscript).also { r ->
                        val ms = (System.nanoTime() - started) / 1_000_000
                        logger?.i(ZKP_TAG, "ZK verify ${r.docType} spec=${r.zkSystemSpecId}: proofValid=${r.proofValid}" +
                            (r.proofError?.let { " ($it)" } ?: "") +
                            ", issuerTrusted=${r.issuerTrusted}, fresh=${r.fresh} (timestamp=${r.timestamp}), ${ms} ms")
                    }
                }
                TransferEvent.ResponseReceived(DeviceResponse(parsed, deviceResponseBytes, results))
            } catch (e: Exception) {
                logger?.e(ZKP_TAG, "ZK verification failed: ${e.message}", e)
                TransferEvent.Error(e)
            }
            executor.execute { listener?.onEvent(event) }
        }
    }

    private fun Context.mainExecutor(): Executor {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            mainExecutor
        } else {
            ContextCompat.getMainExecutor(context)
        }
    }
    companion object {
        private const val TAG = "TransferManager"
        private const val ZKP_TAG = "ZKP"
        private const val RESPONSE = "response"
    }
}