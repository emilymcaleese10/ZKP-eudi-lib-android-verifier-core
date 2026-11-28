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
package eu.europa.ec.eudi.verifier.core.zkp

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.request.DeviceRequestEncoder
import eu.europa.ec.eudi.verifier.core.request.DocRequest
import eu.europa.ec.eudi.verifier.core.request.ZkProofRequest
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.response.PresentationRoute
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.response.DeviceResponseGenerator
import org.multipaz.mdoc.response.DeviceResponseParser
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import java.security.cert.X509Certificate
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.multipaz.mdoc.request.DeviceRequest as MultipazDeviceRequest

/**
 * Gate 2: verifier request -> wallet-side proof -> verifier checks, in one process, no Bluetooth.
 *
 * The wallet side repeats wallet-core's own Multipaz calls (DeviceRequestProcessor parses with
 * DeviceRequest.fromDataItem; ZkpSupport.matchZkSystem picks a spec with getMatchingSystemSpec;
 * ProcessedDeviceRequest.addZkDocumentResponse calls generateProof and
 * DeviceResponseGenerator.addZkDocument), so the request format, the advertised circuits and the
 * response are exercised exactly as the wallet would. Needs a phone or arm64/x86_64 emulator.
 */
@RunWith(AndroidJUnit4::class)
class Gate2LoopbackTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val repo: ZkSystemRepository = LongfellowCircuits.zkSystemRepository(context)
    private val issuer = TestPki.createIssuer()
    private val transcriptBytes = MdocFixtures.sessionTranscript("gate2")
    private val transcript = Cbor.decode(transcriptBytes)

    private fun trustManagerFor(root: X509Certificate) =
        TrustManager(storage = EphemeralStorage(), identifier = "gate2").apply {
            runBlocking { addX509Cert(X509Cert(ByteString(root.encoded)), TrustMetadata(displayName = "root")) }
        }

    /** Wallet side, mirroring wallet-core's ZK response path. Returns DeviceResponse bytes. */
    private fun walletRespond(requestBytes: ByteArray): ByteArray = runBlocking {
        val parsed = MultipazDeviceRequest.fromDataItem(Cbor.decode(requestBytes))
        val docRequest = parsed.docRequests.single()
        val zkRequest = assertNotNull(docRequest.docRequestInfo?.zkRequest, "request has no zkRequest")
        val claims = docRequest.nameSpaces.flatMap { (ns, elements) ->
            elements.map { (name, retain) ->
                MdocRequestedClaim(docType = docRequest.docType, namespaceName = ns, dataElementName = name, intentToRetain = retain)
            }
        }
        val (system, spec) = assertNotNull(
            zkRequest.systemSpecs.firstNotNullOfOrNull { requested ->
                repo.lookup(requested.system)?.let { sys ->
                    sys.getMatchingSystemSpec(zkRequest.systemSpecs, claims)?.let { sys to it }
                }
            },
            "wallet found no matching circuit among ${zkRequest.systemSpecs.map { it.id }}",
        )
        val document = MdocDocument.fromDataItem(
            Cbor.decode(
                MdocFixtures.documentBytes(
                    MdocFixtures.DocumentSpec(
                        docType = MdocFixtures.PID_DOCTYPE,
                        elements = listOf(MdocFixtures.Element(MdocFixtures.PID_NAMESPACE, "age_over_18", true)),
                        documentSigner = issuer.documentSigner,
                    ),
                    transcriptBytes,
                )
            )
        )
        val started = System.nanoTime()
        val zk = system.generateProof(spec, document, transcript)
        Log.i("ZKP", "Gate2 wallet generateProof ${(System.nanoTime() - started) / 1_000_000} ms, spec ${spec.id}")
        DeviceResponseGenerator(0).addZkDocument(zk).generate()
    }

    private fun roundTrip(trustRoot: X509Certificate): DeviceResponse = runBlocking {
        val request = DeviceRequest(
            listOf(
                DocRequest(
                    MdocFixtures.PID_DOCTYPE,
                    mapOf(MdocFixtures.PID_NAMESPACE to mapOf("age_over_18" to false)),
                    null,
                    zkProof = ZkProofRequest(required = true),
                )
            )
        )
        val requestBytes = DeviceRequestEncoder.encode(request, transcriptBytes, ZkConfig(repo))
        val responseBytes = walletRespond(requestBytes)
        Log.i("ZKP", "Gate2 request ${requestBytes.size} bytes, response ${responseBytes.size} bytes")

        val parsed = DeviceResponseParser(responseBytes, transcriptBytes).parse()
        val verifier = ZkProofVerifier(ZkConfig(repo), trustManagerFor(trustRoot))
        val started = System.nanoTime()
        val results = parsed.zkDocuments.map { verifier.verify(it, transcript) }
        Log.i("ZKP", "Gate2 verifier ${(System.nanoTime() - started) / 1_000_000} ms: $results")
        DeviceResponse(parsed, responseBytes, results)
    }

    @Test
    fun ageOverEighteenRoundTripIsValid() {
        val response = roundTrip(issuer.ca.certificate)
        assertTrue(response.deviceResponse.documents.isEmpty(), "full document was disclosed")
        assertEquals(PresentationRoute.ZK_PROOF, response.routeFor(MdocFixtures.PID_DOCTYPE))
        val result = response.zkResults.single()
        assertTrue(result.proofValid, "proof: ${result.proofError}")
        assertTrue(result.issuerTrusted, "issuer: ${result.trustResult}")
        assertTrue(result.fresh, "timestamp: ${result.timestamp}")
        assertEquals(true, result.claims[MdocFixtures.PID_NAMESPACE]?.get("age_over_18"))
    }

    @Test
    fun untrustedIssuerIsReportedWithValidProof() {
        val other = TestPki.createIssuer(caCommonName = "Other IACA")
        val result = roundTrip(other.ca.certificate).zkResults.single()
        assertTrue(result.proofValid, "proof: ${result.proofError}")
        assertFalse(result.issuerTrusted)
        assertFalse(result.isValid)
    }
}
