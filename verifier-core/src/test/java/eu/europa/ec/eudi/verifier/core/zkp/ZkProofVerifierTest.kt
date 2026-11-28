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

import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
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
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * ZkProofVerifier on the JVM. Longfellow's native library does not load here, so a fake
 * [ZkSystem] stands in for the proof check; trust and freshness use the real code.
 */
class ZkProofVerifierTest {

    private val now = Instant.parse("2026-11-28T12:00:00Z")
    private val clock = object : Clock { override fun now(): Instant = now }
    private val transcript: DataItem = Cbor.decode(MdocFixtures.sessionTranscript("zk-unit"))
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
    private val repo = ZkSystemRepository().add(fake)

    private fun trustManagerFor(vararg roots: X509Certificate) =
        TrustManager(storage = EphemeralStorage(), identifier = "zk-test").apply {
            runBlocking {
                roots.forEach { addX509Cert(X509Cert(ByteString(it.encoded)), TrustMetadata(displayName = "root")) }
            }
        }

    private fun zkDocument(
        specId: String = "fake_spec",
        timestamp: Instant = now,
        chain: X509CertChain? = X509CertChain(listOf(X509Cert(ByteString(issuer.documentSigner.certificate.encoded)))),
    ) = ZkDocument(
        documentData = ZkDocumentData(
            zkSystemSpecId = specId,
            docType = MdocFixtures.PID_DOCTYPE,
            timestamp = timestamp,
            issuerSigned = mapOf(MdocFixtures.PID_NAMESPACE to mapOf("age_over_18" to Simple.TRUE)),
            deviceSigned = emptyMap(),
            msoX5chain = chain,
        ),
        proof = ByteString(byteArrayOf(1)),
    )

    private fun verifier(
        tolerance: Duration = ZkConfig.DEFAULT_FRESHNESS_TOLERANCE,
        trusted: Boolean = true,
        withTrustManager: Boolean = true,
    ): ZkProofVerifier {
        val tm = when {
            !withTrustManager -> null
            trusted -> trustManagerFor(issuer.ca.certificate)
            else -> trustManagerFor(TestPki.createIssuer(caCommonName = "Other IACA").ca.certificate)
        }
        return ZkProofVerifier(ZkConfig(repo, tolerance), tm, clock)
    }

    @Test
    fun `valid proof from a trusted issuer at the current time is valid`() = runBlocking<Unit> {
        val r = verifier().verify(zkDocument(), transcript)
        assertTrue(r.proofValid)
        assertNull(r.proofError)
        assertTrue(r.issuerTrusted)
        assertTrue(r.fresh)
        assertTrue(r.isValid)
        assertEquals("fake_spec", r.zkSystemSpecId)
        assertEquals(true, r.claims[MdocFixtures.PID_NAMESPACE]?.get("age_over_18"))
    }

    @Test
    fun `failed proof is reported and the other checks still run`() = runBlocking<Unit> {
        fake.failWith = ProofVerificationFailureException("bad proof")
        val r = verifier().verify(zkDocument(), transcript)
        assertFalse(r.proofValid)
        assertTrue(r.proofError!!.contains("bad proof"))
        assertTrue(r.issuerTrusted)
        assertTrue(r.fresh)
        assertFalse(r.isValid)
    }

    @Test
    fun `unknown spec id is an invalid proof`() = runBlocking<Unit> {
        val r = verifier().verify(zkDocument(specId = "nope"), transcript)
        assertFalse(r.proofValid)
        assertTrue(r.proofError!!.startsWith("Unknown ZK system spec"))
    }

    @Test
    fun `issuer outside the trust store is not trusted`() = runBlocking<Unit> {
        val r = verifier(trusted = false).verify(zkDocument(), transcript)
        assertTrue(r.proofValid)
        assertFalse(r.issuerTrusted)
        assertFalse(assertNotNull(r.trustResult).isTrusted)
        assertFalse(r.isValid)
    }

    @Test
    fun `no trust manager means issuer not trusted and no trust result`() = runBlocking<Unit> {
        val r = verifier(withTrustManager = false).verify(zkDocument(), transcript)
        assertFalse(r.issuerTrusted)
        assertNull(r.trustResult)
    }

    @Test
    fun `missing msoX5chain means issuer not trusted`() = runBlocking<Unit> {
        val r = verifier().verify(zkDocument(chain = null), transcript)
        assertFalse(r.issuerTrusted)
        assertNull(r.trustResult)
    }

    @Test
    fun `freshness uses the default five minute tolerance in both directions`() = runBlocking<Unit> {
        val v = verifier()
        assertTrue(v.verify(zkDocument(timestamp = now - 4.minutes), transcript).fresh)
        assertFalse(v.verify(zkDocument(timestamp = now - 6.minutes), transcript).fresh)
        assertFalse(v.verify(zkDocument(timestamp = now + 6.minutes), transcript).fresh)
    }

    @Test
    fun `custom tolerance is applied`() = runBlocking<Unit> {
        val r = verifier(tolerance = 1.minutes).verify(zkDocument(timestamp = now - 2.minutes), transcript)
        assertFalse(r.fresh)
    }

    @Test
    fun `zero tolerance is rejected`() {
        assertFailsWith<IllegalArgumentException> { ZkConfig(repo, Duration.ZERO) }
    }
}
