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
import eu.europa.ec.eudi.verifier.core.response.DocumentValidity
import eu.europa.ec.eudi.verifier.core.response.ElementMsoResult
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import org.junit.Rule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Responses with one specific defect each. Each test checks that the library reports exactly
 * that defect and nothing else, either as a flag in [DocumentValidity] (the response still
 * parses) or as a [TransferEvent.Error] (the response is rejected).
 *
 * These are the security checks an age-verification verifier relies on. After the Multipaz
 * upgrade every one of them must behave the same way. In particular, the 0.101 parser catches
 * `Exception` (not `Throwable`) around the issuer signature check, so a corrupt signature must
 * still come back as `false` and not as a crash.
 */
class DeviceResponseTamperingRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val issuer = TestPki.createIssuer()
    private val logger = RecordingLogger().also { diagnostics.watch(it) }

    private val elements = listOf(
        Element(MDL_NAMESPACE, "family_name", "Doe"),
        Element(MDL_NAMESPACE, "age_over_18", false),
        Element(MDL_NAMESPACE, "issuing_country", "UT"),
    )

    private fun spec(
        tamperElement: String? = null,
        omitDigestFor: String? = null,
        corruptIssuerSignature: Boolean = false,
        deviceAuthSigningKey: java.security.KeyPair? = null,
        msoDocType: String? = null,
    ) = MdocFixtures.DocumentSpec(
        elements = elements,
        documentSigner = issuer.documentSigner,
        tamperElement = tamperElement,
        omitDigestFor = omitDigestFor,
        corruptIssuerSignature = corruptIssuerSignature,
        deviceAuthSigningKey = deviceAuthSigningKey,
        msoDocType = msoDocType,
    )

    private fun deliver(bytes: ByteArray, harness: TransferHarness = TransferHarness(logger = logger)): TransferEvent {
        diagnostics.watch(harness.listener)
        diagnostics.attach("response (CBOR)", MdocFixtures.diagnostics(bytes))
        harness.engage()
        harness.deliverResponse(bytes)
        return harness.listener.awaitOutcome()
    }

    private fun validityOf(bytes: ByteArray): DocumentValidity {
        val outcome = deliver(bytes)
        assertIs<TransferEvent.ResponseReceived>(outcome, "this defect should be reported, not rejected; got $outcome")
        return outcome.response.documentsValidity.single()
    }

    // ---- defects reported as flags ----

    @Test
    fun `changed element value breaks data integrity for that element only`() {
        val validity = validityOf(MdocFixtures.deviceResponse(spec(tamperElement = "age_over_18"), MdocFixtures.sessionTranscript()))

        assertFalse(validity.isDataIntegrityIntact, "a changed value must break integrity")
        assertTrue(validity.isIssuerSignatureValid, "the MSO itself is still correctly signed")
        assertTrue(validity.isDeviceSignatureValid)
        assertEquals(
            setOf(
                ElementMsoResult(MDL_NAMESPACE, "family_name", true),
                ElementMsoResult(MDL_NAMESPACE, "age_over_18", false),
                ElementMsoResult(MDL_NAMESPACE, "issuing_country", true),
            ),
            validity.elementMsoResults.toSet()
        )
    }

    @Test
    fun `changed element value is still returned as a claim`() {
        // Current behaviour: the tampered value is exposed in documentsClaims. Callers must check
        // documentsValidity before trusting a claim. Pinned here so a change is noticed.
        val outcome = deliver(MdocFixtures.deviceResponse(spec(tamperElement = "age_over_18"), MdocFixtures.sessionTranscript()))
        assertIs<TransferEvent.ResponseReceived>(outcome)
        assertEquals(true, outcome.response.documentsClaims.single().claims.getValue(MDL_NAMESPACE)["age_over_18"])
    }

    @Test
    fun `digest mismatch is logged as a warning by Multipaz`() {
        // Multipaz logs "hash mismatch" through its own Logger, which the harness routes into the
        // library logger the same way EudiVerifier.Builder does (WARNING is mapped to INFO).
        validityOf(MdocFixtures.deviceResponse(spec(tamperElement = "family_name"), MdocFixtures.sessionTranscript()))
        assertTrue(
            logger.hasMessage(Logger.LEVEL_INFO, containing = "hash mismatch for data element $MDL_NAMESPACE family_name"),
            "expected Multipaz's digest-mismatch warning (mapped to INFO). Log:\n${logger.dump()}"
        )
    }

    @Test
    fun `corrupted issuer signature is reported as invalid`() {
        val validity = validityOf(MdocFixtures.deviceResponse(spec(corruptIssuerSignature = true), MdocFixtures.sessionTranscript()))
        assertFalse(validity.isIssuerSignatureValid)
        assertTrue(validity.isDataIntegrityIntact, "digests still match the (unsigned) MSO")
        assertTrue(validity.isDeviceSignatureValid)
    }

    @Test
    fun `device signature made with another key is reported as invalid`() {
        val validity = validityOf(
            MdocFixtures.deviceResponse(spec(deviceAuthSigningKey = TestPki.newEcKeyPair()), MdocFixtures.sessionTranscript())
        )
        assertFalse(validity.isDeviceSignatureValid, "device key in the MSO did not sign DeviceAuthentication")
        assertTrue(validity.isIssuerSignatureValid)
        assertTrue(validity.isDataIntegrityIntact)
    }

    @Test
    fun `device signature from another session is reported as invalid`() {
        // Replay protection: the wallet signed over a different SessionTranscript.
        val harness = TransferHarness(sessionTranscript = MdocFixtures.sessionTranscript("verifier-session"), logger = logger)
        val bytes = MdocFixtures.deviceResponse(spec(), MdocFixtures.sessionTranscript("some-other-session"))
        val outcome = deliver(bytes, harness)
        assertIs<TransferEvent.ResponseReceived>(outcome)
        val validity = outcome.response.documentsValidity.single()
        assertFalse(validity.isDeviceSignatureValid)
        assertTrue(validity.isIssuerSignatureValid)
    }

    @Test
    fun `untampered control response is fully valid`() {
        // Control for the tests above: the same spec with no defect.
        val validity = validityOf(MdocFixtures.deviceResponse(spec(), MdocFixtures.sessionTranscript()))
        assertTrue(validity.isIssuerSignatureValid && validity.isDeviceSignatureValid && validity.isDataIntegrityIntact)
    }

    // ---- defects that reject the response ----

    @Test
    fun `element without a digest in the MSO rejects the response`() {
        val outcome = deliver(MdocFixtures.deviceResponse(spec(omitDigestFor = "family_name"), MdocFixtures.sessionTranscript()))
        assertIs<TransferEvent.Error>(outcome)
        assertIs<IllegalArgumentException>(outcome.error)
        assertTrue(outcome.error.message!!.contains("No digestID MSO entry"), "message: ${outcome.error.message}")
    }

    @Test
    fun `MSO docType different from document docType rejects the response`() {
        val outcome = deliver(MdocFixtures.deviceResponse(spec(msoDocType = "org.example.other"), MdocFixtures.sessionTranscript()))
        assertIs<TransferEvent.Error>(outcome)
        assertIs<IllegalArgumentException>(outcome.error)
        assertTrue(outcome.error.message!!.contains("does not match docType"), "message: ${outcome.error.message}")
    }

    @Test
    fun `unsupported DeviceResponse version rejects the response`() {
        val outcome = deliver(
            MdocFixtures.deviceResponse(listOf(spec()), MdocFixtures.sessionTranscript(), version = "0.9")
        )
        assertIs<TransferEvent.Error>(outcome)
        assertTrue(outcome.error.message!!.contains("not >= '1.0'"), "message: ${outcome.error.message}")
    }

    @Test
    fun `bytes that are not CBOR reject the response and close the session`() {
        val harness = TransferHarness(logger = logger)
        val outcome = deliver(byteArrayOf(0x01, 0x02, 0x03, 0xFF.toByte()), harness)
        assertIs<TransferEvent.Error>(outcome)
        assertTrue(harness.disconnectCount >= 1, "session must be closed after an error")
        assertTrue(logger.hasMessage(Logger.LEVEL_ERROR, "TransferManager", "Error"), "error should be logged. Log:\n${logger.dump()}")
    }

    @Test
    fun `response without documents parses to an empty result`() {
        // A wallet that declines to share returns no documents. Current behaviour: no error,
        // empty lists.
        val outcome = deliver(MdocFixtures.deviceResponse(emptyList(), MdocFixtures.sessionTranscript(), status = 0))
        assertIs<TransferEvent.ResponseReceived>(outcome)
        assertTrue(outcome.response.documentsClaims.isEmpty())
        assertTrue(outcome.response.documentsValidity.isEmpty())
    }

    @Test
    fun `only the defective document is flagged in a multi-document response`() {
        val bytes = MdocFixtures.deviceResponse(
            listOf(
                spec(),
                spec(corruptIssuerSignature = true).copy(docType = MDL_DOCTYPE),
            ),
            MdocFixtures.sessionTranscript(),
        )
        val outcome = deliver(bytes)
        assertIs<TransferEvent.ResponseReceived>(outcome)
        val (first, second) = outcome.response.documentsValidity
        assertTrue(first.isIssuerSignatureValid)
        assertFalse(second.isIssuerSignatureValid)
    }
}
