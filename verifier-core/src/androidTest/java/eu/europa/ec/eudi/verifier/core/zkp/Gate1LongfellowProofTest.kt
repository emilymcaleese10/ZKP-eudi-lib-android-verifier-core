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
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Gate 1: a real Longfellow proof, generated from a fixture mdoc with the bundled v7 circuits
 * and verified on the device. No wallet and no Bluetooth: if this fails, the problem is in the
 * circuits, the credential or Longfellow itself, not in the transfer code.
 *
 * Needs a phone or an arm64/x86_64 emulator (libzkp.so is not available on the JVM).
 * Timings and proof size are logged with tag "ZKP".
 */
@RunWith(AndroidJUnit4::class)
class Gate1LongfellowProofTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val repo: ZkSystemRepository = LongfellowCircuits.zkSystemRepository(context)
    private val system: ZkSystem = assertNotNull(repo.lookup("longfellow-libzk-v1"), "Longfellow system not in repository")
    private val issuer = TestPki.createIssuer()
    private val transcriptBytes = MdocFixtures.sessionTranscript("gate1")
    private val transcript = Cbor.decode(transcriptBytes)

    private fun ageOnlyDocument(): MdocDocument = runBlocking {
        val bytes = MdocFixtures.documentBytes(
            MdocFixtures.DocumentSpec(
                docType = MdocFixtures.PID_DOCTYPE,
                elements = listOf(MdocFixtures.Element(MdocFixtures.PID_NAMESPACE, "age_over_18", true)),
                documentSigner = issuer.documentSigner,
            ),
            transcriptBytes,
        )
        MdocDocument.fromDataItem(Cbor.decode(bytes))
    }

    private fun ageSpec(): ZkSystemSpec {
        val claims = listOf(
            MdocRequestedClaim(
                docType = MdocFixtures.PID_DOCTYPE,
                namespaceName = MdocFixtures.PID_NAMESPACE,
                dataElementName = "age_over_18",
                intentToRetain = false,
            )
        )
        val spec = assertNotNull(
            system.getMatchingSystemSpec(repo.getAllZkSystemSpecs(), claims),
            "No bundled circuit matches one attribute",
        )
        assertEquals(1L, spec.getParam<Long>("num_attributes"))
        return spec
    }

    private fun prove(spec: ZkSystemSpec): ZkDocument {
        val started = System.nanoTime()
        val zk = system.generateProof(spec, ageOnlyDocument(), transcript)
        Log.i("ZKP", "Gate1 generateProof ${(System.nanoTime() - started) / 1_000_000} ms, proof ${zk.proof.size} bytes, spec ${spec.id}")
        return zk
    }

    @Test
    fun proofFromFixtureMdocVerifies() {
        val spec = ageSpec()
        val zk = prove(spec)
        val started = System.nanoTime()
        system.verifyProof(zk, spec, transcript)
        Log.i("ZKP", "Gate1 verifyProof ${(System.nanoTime() - started) / 1_000_000} ms")
    }

    @Test
    fun proofIsBoundToTheSession() {
        val spec = ageSpec()
        val zk = prove(spec)
        val otherTranscript = Cbor.decode(MdocFixtures.sessionTranscript("other"))
        assertFails { system.verifyProof(zk, spec, otherTranscript) }
    }

    @Test
    fun tamperedProofIsRejected() {
        val spec = ageSpec()
        val zk = prove(spec)
        val bytes = zk.proof.toByteArray()
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 0x01).toByte()
        val tampered = ZkDocument(zk.documentData, ByteString(bytes))
        assertFails { system.verifyProof(tampered, spec, transcript) }
    }

    @Test
    fun libraryVerifierAcceptsTheProof() = runBlocking<Unit> {
        val zk = prove(ageSpec())
        val trustManager = TrustManager(storage = EphemeralStorage(), identifier = "gate1").apply {
            addX509Cert(X509Cert(ByteString(issuer.ca.certificate.encoded)), TrustMetadata(displayName = "Test IACA"))
        }
        val result = ZkProofVerifier(ZkConfig(repo), trustManager).verify(zk, transcript)
        Log.i("ZKP", "Gate1 ZkProofVerifier: $result")
        assertTrue(result.proofValid, "proof: ${result.proofError}")
        assertTrue(result.issuerTrusted, "issuer: ${result.trustResult}")
        assertTrue(result.fresh, "fresh: ${result.timestamp}")
        assertEquals(true, result.claims[MdocFixtures.PID_NAMESPACE]?.get("age_over_18"))
    }
}
