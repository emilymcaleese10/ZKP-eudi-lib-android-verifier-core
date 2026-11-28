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
import android.content.res.Resources
import eu.europa.ec.eudi.verifier.core.CertificatesProvider
import eu.europa.ec.eudi.verifier.core.EudiVerifier
import eu.europa.ec.eudi.verifier.core.EudiVerifierConfig
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import eu.europa.ec.eudi.verifier.core.trust.IssuerInfo
import eu.europa.ec.eudi.verifier.core.trust.issuerInfo
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Rule
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.javaX509Certificate
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * Issuer trust through the real trust manager that `EudiVerifier.Builder` creates from the
 * configured certificates. This is how the verifier app decides "issuer trusted" on the result
 * screen.
 *
 * Upgrade risk (largest in the bump): Multipaz 0.101 removes `TrustManagerLocal` (the builder
 * uses it today), turns `TrustManager` from an interface into a class, and changes `X509Cert` to
 * take a `ByteString`. The builder has to be rewritten, and these tests check that the rewritten
 * trust store gives the same answers: same trusted/untrusted decisions, same chain, same
 * IssuerInfo, same handling of validity periods.
 */
class DocumentTrustRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }
    private val issuer = TestPki.createIssuer(caCommonName = "Utopia Test IACA", dsCommonName = "Utopia Test DS")

    private val checkTime: Instant = Instant.fromEpochMilliseconds(TestPki.TRUST_CHECK_TIME.toEpochMilli())

    @AfterTest
    fun tearDown() = MultipazLogs.toStdout()

    private fun verifier(configure: EudiVerifier.Builder.() -> Unit): EudiVerifier =
        EudiVerifier(
            mockk<Context>(relaxed = true),
            EudiVerifierConfig { configureLogging(Logger.LEVEL_DEBUG) }
        ) {
            // Qualified: inside the builder lambda a bare `logger` is Builder.logger (null).
            withLogger(this@DocumentTrustRegressionTest.logger)
            configure()
        }

    private fun responseSignedBy(signer: TestPki.Credential, extraChain: List<X509Certificate> = emptyList()): DeviceResponse {
        val harness = TransferHarness(logger = logger)
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                documentSigner = signer,
                extraChainCertificates = extraChain,
            ),
            harness.sessionTranscript,
        )
        harness.engage()
        harness.deliverResponse(bytes)
        return assertIs<TransferEvent.ResponseReceived>(harness.listener.awaitOutcome()).response
    }

    private fun DeviceResponse.document() = deviceResponse.documents.single()

    @Test
    fun `document from a trusted CA is trusted`() = runTest {
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)

        assertTrue(result.isTrusted, "error: ${result.error}")
        assertNull(result.error)
        val chain = assertNotNull(result.trustChain).certificates
        assertEquals(2, chain.size, "chain = document signer + trusted CA")
        assertContentEquals(issuer.documentSigner.certificate.encoded, chain[0].encodedCertificateBytes())
        assertContentEquals(issuer.ca.certificate.encoded, chain[1].encodedCertificateBytes())
    }

    @Test
    fun `KNOWN BUG - issuer info is empty because X500Name components are keyed by OID`() = runTest {
        // IssuerInfo(X509Cert) looks up subject.components["CN"], ["O"] and ["C"], but Multipaz
        // keys components by OID ("2.5.4.3" for CN), in 0.93 and in 0.101. So every IssuerInfo
        // is ("", null, null) for every certificate. This test pins today's behaviour so the
        // upgrade does not change it unnoticed. When the bug is fixed (for example using
        // OID.COMMON_NAME.oid, or the commonName property added in 0.101), this test fails:
        // replace the expected value with
        // IssuerInfo("Utopia Test DS", "EUDI Verifier Tests", "UT").
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertTrue(result.isTrusted)
        assertEquals(IssuerInfo(commonName = "", organization = null, country = null), result.issuerInfo)
    }

    @Test
    fun `document from an unknown CA is not trusted`() = runTest {
        val otherIssuer = TestPki.createIssuer(caCommonName = "Unknown IACA")
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val result = verifier.isDocumentTrusted(responseSignedBy(otherIssuer.documentSigner).document(), checkTime)

        assertFalse(result.isTrusted)
        assertNotNull(result.error, "an untrusted result should carry the reason")
        assertNull(result.trustChain)
        assertNull(result.issuerInfo)
    }

    @Test
    fun `nothing is trusted when no certificates are configured`() = runTest {
        val verifier = verifier { }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertFalse(result.isTrusted)
    }

    @Test
    fun `expired document signer is not trusted but the chain is still reported`() = runTest {
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val afterExpiry = Instant.parse("2031-01-01T00:00:00Z")
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), afterExpiry)

        assertFalse(result.isTrusted)
        // Wording differs by version: 0.93 "Certificate is no longer valid", 0.101
        // X509CertChainValidationException.Expired "certificate is expired at ...".
        assertTrue(
            Regex("no longer valid|is expired").containsMatchIn(result.error?.message.orEmpty()),
            "expected an expiry error, got: ${result.error}"
        )
        assertNotNull(result.trustChain, "chain could be built, only validation failed")
    }

    @Test
    fun `document signer that is not yet valid is not trusted`() = runTest {
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val beforeValidity = Instant.parse("2024-06-01T00:00:00Z")
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), beforeValidity)

        assertFalse(result.isTrusted)
        // Wording differs by version: 0.93 "Certificate is not yet valid", 0.101
        // X509CertChainValidationException.NotYetValid "certificate is not valid before ...".
        assertTrue(
            Regex("not yet valid|not valid before").containsMatchIn(result.error?.message.orEmpty()),
            "expected a not-yet-valid error, got: ${result.error}"
        )
    }

    @Test
    fun `document signer from another country than its CA is still trusted`() = runTest {
        // Multipaz 0.101 can enforce ISO 18013-5 2nd ed. clause 12.8.3 (the DS countryName must
        // equal the IACA's), but only for IACA trust points or when a docType is passed to verify.
        // The builder adds plain X.509 trust points and isDocumentTrusted passes no docType, so
        // the rule is not applied, matching 0.93. If this starts failing, something switched those
        // rules on (for example a docType passed for ZK verification, or VICAL trust lists).
        val foreignSigner = TestPki.createDocumentSigner(issuer.ca, commonName = "Foreign DS", country = "FC")
        val verifier = verifier { trustedCertificates(listOf(issuer.ca.certificate)) }
        val result = verifier.isDocumentTrusted(responseSignedBy(foreignSigner).document(), checkTime)
        assertTrue(result.isTrusted, "error: ${result.error}")
    }

    @Test
    fun `document is trusted when one of several CAs issued it`() = runTest {
        val others = (1..3).map { TestPki.createCa(commonName = "Other IACA $it").certificate }
        val verifier = verifier { trustedCertificates(others + issuer.ca.certificate) }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertTrue(result.isTrusted, "error: ${result.error}")
    }

    @Test
    fun `document signer certificate configured directly as a trust anchor is trusted`() = runTest {
        // Multipaz accepts a one-certificate chain that is itself a trust point (used at test
        // events, where readers or issuers share leaf certificates).
        val verifier = verifier { trustedCertificates(listOf(issuer.documentSigner.certificate)) }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertTrue(result.isTrusted, "error: ${result.error}")
    }

    @Test
    fun `certificates from a provider are trusted`() = runTest {
        val verifier = verifier { trustedCertificates(CertificatesProvider { listOf(issuer.ca.certificate) }) }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertTrue(result.isTrusted, "error: ${result.error}")
    }

    @Test
    fun `static certificate list takes precedence over a provider`() = runTest {
        val otherCa = TestPki.createCa(commonName = "Static IACA")
        val verifier = verifier {
            trustedCertificates(listOf(otherCa.certificate))
            trustedCertificates(CertificatesProvider { listOf(issuer.ca.certificate) })
        }
        val result = verifier.isDocumentTrusted(responseSignedBy(issuer.documentSigner).document(), checkTime)
        assertFalse(result.isTrusted, "provider certificates should be ignored when a static list is set")
    }

    @Test
    fun `raw resource provider loads PEM certificates and skips unreadable ones`() = runTest {
        val pem = "-----BEGIN CERTIFICATE-----\n" +
                Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(issuer.ca.certificate.encoded) +
                "\n-----END CERTIFICATE-----\n"
        val resources = mockk<Resources> {
            every { openRawResource(1) } answers { pem.byteInputStream() }
            every { openRawResource(2) } answers { "not a certificate".byteInputStream() }
        }
        val context = mockk<Context>(relaxed = true) { every { this@mockk.resources } returns resources }

        val certificates = CertificatesProvider.fromRawResources(context, listOf(1, 2), logger).getCertificates()

        assertEquals(1, certificates.size)
        assertContentEquals(issuer.ca.certificate.encoded, certificates.single().encoded)
        assertTrue(logger.hasMessage(Logger.LEVEL_ERROR, "CertificateProvider", "R.raw ID 2"), logger.dump())
    }
}

/**
 * DER bytes of a Multipaz certificate via `javaX509Certificate`, which exists in both 0.93 and
 * 0.101 (the raw-bytes property is renamed between them: `encodedCertificate` → `encoded`).
 */
private fun X509Cert.encodedCertificateBytes(): ByteArray = javaX509Certificate.encoded
