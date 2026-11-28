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

import android.content.Context
import com.android.identity.android.mdoc.deviceretrieval.VerificationHelper
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.request.DocRequest
import eu.europa.ec.eudi.verifier.core.request.ZkProofRequest
import eu.europa.ec.eudi.verifier.core.response.PresentationRoute
import eu.europa.ec.eudi.verifier.core.testsupport.CapturingTransferListener
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.zkp.ZkConfig
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.response.DeviceResponseGenerator
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.request.RequestedClaim
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant
import org.multipaz.mdoc.request.DeviceRequest as MultipazDeviceRequest

/**
 * The ZK route through the real TransferManagerImpl, with only the transport mocked and a fake
 * ZkSystem in place of Longfellow (whose native library does not load on the JVM).
 */
class TransferManagerZkTest {

    private val transcript = MdocFixtures.sessionTranscript("zk-transfer")
    private val issuer = TestPki.createIssuer()

    private class FakeZkSystem(var failWith: Exception? = null) : ZkSystem {
        override val name: String = "fake"
        override val systemSpecs: List<ZkSystemSpec> = listOf(ZkSystemSpec(id = "fake_spec", system = "fake"))
        override fun generateProof(
            zkSystemSpec: ZkSystemSpec,
            document: MdocDocument,
            sessionTranscript: DataItem,
            timestamp: Instant,
        ): ZkDocument = throw NotImplementedError()
        override fun verifyProof(zkDocument: ZkDocument, zkSystemSpec: ZkSystemSpec, sessionTranscript: DataItem) {
            failWith?.let { throw it }
        }
        override fun getMatchingSystemSpec(
            zkSystemSpecs: List<ZkSystemSpec>,
            requestedClaims: List<RequestedClaim>,
        ): ZkSystemSpec? = null
    }

    private val fake = FakeZkSystem()

    private inner class Setup(
        zkConfigured: Boolean = true,
        dispatcher: CoroutineDispatcher = Dispatchers.Unconfined,
    ) {
        val logger = RecordingLogger()
        val listener = CapturingTransferListener()
        val sent: MutableList<ByteArray> = CopyOnWriteArrayList()
        var disconnects = 0
        private lateinit var transport: VerificationHelper.Listener
        private val helper: VerificationHelper = mockk(relaxed = true)
        private val config: TransferConfig = mockk(relaxed = true) {
            every { bleUseL2CAP } returns false
            every { bleClearCache } returns false
            every { zkConfig } returns if (zkConfigured) ZkConfig(ZkSystemRepository().add(fake)) else null
        }
        private val trustManager = TrustManager(storage = EphemeralStorage(), identifier = "zk-transfer").apply {
            runBlocking { addX509Cert(X509Cert(ByteString(issuer.ca.certificate.encoded)), TrustMetadata(displayName = "Test IACA")) }
        }
        val manager = TransferManagerImpl(
            context = mockk<Context>(relaxed = true),
            config = config,
            logger = logger as Logger,
            verificationHelperFactory = { _, l, _, _ -> transport = l; helper },
            trustManager = trustManager,
            zkDispatcher = dispatcher,
            zkEventExecutor = Executor { it.run() },
        )

        init {
            MultipazLogs.routeTo(logger)
            every { helper.sessionTranscript } returns transcript
            val captured = slot<ByteArray>()
            every { helper.sendRequest(capture(captured)) } answers { sent += captured.captured }
            every { helper.disconnect() } answers { disconnects++ }
            manager.addListener(listener)
            manager.startQRDeviceEngagement(TransferHarness.SAMPLE_QR)
        }

        fun deliver(bytes: ByteArray) = transport.onResponseReceived(bytes)
    }

    private fun zkRequest() = DeviceRequest(
        listOf(
            DocRequest(
                MdocFixtures.PID_DOCTYPE,
                mapOf(MdocFixtures.PID_NAMESPACE to mapOf("age_over_18" to false)),
                null,
                zkProof = ZkProofRequest(),
            )
        )
    )

    private fun zkResponseBytes(): ByteArray {
        val zk = ZkDocument(
            documentData = ZkDocumentData(
                zkSystemSpecId = "fake_spec",
                docType = MdocFixtures.PID_DOCTYPE,
                timestamp = Instant.fromEpochSeconds(Clock.System.now().epochSeconds),
                issuerSigned = mapOf(MdocFixtures.PID_NAMESPACE to mapOf("age_over_18" to Simple.TRUE)),
                deviceSigned = emptyMap(),
                msoX5chain = X509CertChain(listOf(X509Cert(ByteString(issuer.documentSigner.certificate.encoded)))),
            ),
            proof = ByteString(byteArrayOf(1)),
        )
        return DeviceResponseGenerator(0).addZkDocument(zk).generate()
    }

    @Test
    fun `ZK request is sent in the new format`() {
        val s = Setup()
        s.manager.sendRequest(zkRequest())
        s.listener.await<TransferEvent.RequestSent>()
        val parsed = MultipazDeviceRequest.fromDataItem(Cbor.decode(s.sent.single()))
        assertEquals("1.1", parsed.version)
        assertNotNull(parsed.docRequests.single().docRequestInfo?.zkRequest)
    }

    @Test
    fun `ZK request without ZK configured is an error and nothing is sent`() {
        val s = Setup(zkConfigured = false)
        s.manager.sendRequest(zkRequest())
        val error = s.listener.await<TransferEvent.Error>()
        assertIs<IllegalStateException>(error.error)
        assertTrue(s.sent.isEmpty())
    }

    @Test
    fun `ZK response is verified and delivered once with route ZK_PROOF`() {
        val s = Setup()
        s.deliver(zkResponseBytes())
        val event = assertIs<TransferEvent.ResponseReceived>(s.listener.awaitOutcome())
        val result = event.response.zkResults.single()
        assertTrue(result.isValid, "result: $result")
        assertEquals(PresentationRoute.ZK_PROOF, event.response.routeFor(MdocFixtures.PID_DOCTYPE))
        assertEquals(1, s.listener.events.count { it is TransferEvent.ResponseReceived })
        assertEquals(1, s.disconnects)
    }

    @Test
    fun `ZK response is verified off the calling thread`() {
        val s = Setup(dispatcher = Dispatchers.Default)
        s.deliver(zkResponseBytes())
        val event = assertIs<TransferEvent.ResponseReceived>(s.listener.awaitOutcome())
        assertTrue(event.response.zkResults.single().isValid)
    }

    @Test
    fun `failed proof is a result, not an error event`() {
        fake.failWith = ProofVerificationFailureException("bad proof")
        val s = Setup()
        s.deliver(zkResponseBytes())
        val event = assertIs<TransferEvent.ResponseReceived>(s.listener.awaitOutcome())
        val result = event.response.zkResults.single()
        assertFalse(result.proofValid)
        assertTrue(result.proofError!!.contains("bad proof"))
    }

    @Test
    fun `ZK steps are logged with tag ZKP`() {
        val s = Setup()
        s.manager.sendRequest(zkRequest())
        s.deliver(zkResponseBytes())
        s.listener.awaitOutcome()
        assertTrue(s.logger.messages(tag = "ZKP").any { it.startsWith("ZK request") }, s.logger.dump())
        assertTrue(s.logger.messages(tag = "ZKP").any { it.startsWith("ZK verify") }, s.logger.dump())
    }
}
