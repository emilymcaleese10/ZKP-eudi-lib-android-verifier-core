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
import com.upokecenter.cbor.CBORObject
import eu.europa.ec.eudi.verifier.core.EudiVerifier
import eu.europa.ec.eudi.verifier.core.EudiVerifierConfig
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.request.DocRequest
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * The FYP baseline flow, non-ZK, in one place: the verifier asks for `age_over_18`, the wallet
 * answers with an issuer-signed mDL, and the verifier decides "over 18" only if the claim is
 * true, every signature and digest checks out, and the issuer is trusted.
 *
 * Run this class after every change in the project (Multipaz bump, ZK request support, ZK proof
 * verification). It should keep passing unchanged, because the ZK work adds a new path next to
 * this one and must not alter it.
 *
 * ```
 * ./gradlew :verifier-core:testDebugUnitTest --tests '*AgeVerificationEndToEndTest'
 * ```
 */
class AgeVerificationEndToEndTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }
    private val issuer = TestPki.createIssuer(caCommonName = "Utopia IACA", dsCommonName = "Utopia DS")
    private val checkTime = Instant.fromEpochMilliseconds(TestPki.TRUST_CHECK_TIME.toEpochMilli())

    private val verifier = EudiVerifier(mockk<Context>(relaxed = true), EudiVerifierConfig { configureLogging(Logger.LEVEL_DEBUG) }) {
        withLogger(this@AgeVerificationEndToEndTest.logger)
        trustedCertificates(listOf(issuer.ca.certificate))
    }

    @AfterTest
    fun tearDown() = MultipazLogs.toStdout()

    /** What the verifier app shows on its result screen. */
    data class AgeDecision(
        val ageOver18: Boolean?,
        val issuerTrusted: Boolean,
        val signaturesValid: Boolean,
        val dataIntact: Boolean,
    ) {
        val accepted: Boolean get() = ageOver18 == true && issuerTrusted && signaturesValid && dataIntact
    }

    private val ageRequest = DeviceRequest(
        listOf(DocRequest(MDL_DOCTYPE, mapOf(MDL_NAMESPACE to mapOf("age_over_18" to false)), null))
    )

    /** Request → wallet response → parse → trust: the same steps the verifier app runs. */
    private fun verifyAge(walletDocument: (ByteArray) -> ByteArray): AgeDecision = runBlocking {
        val harness = TransferHarness(logger = logger)
        diagnostics.watch(harness.listener)
        harness.engage()

        val requestBytes = harness.send(ageRequest)
        diagnostics.attach("request (CBOR)", MdocFixtures.diagnostics(requestBytes))
        val items = CBORObject.DecodeFromBytes(
            CBORObject.DecodeFromBytes(requestBytes)["docRequests"][0]["itemsRequest"].GetByteString()
        )
        assertEquals(listOf("age_over_18"), items["nameSpaces"][MDL_NAMESPACE].keys.map { it.AsString() })

        val responseBytes = walletDocument(harness.sessionTranscript)
        diagnostics.attach("response (CBOR)", MdocFixtures.diagnostics(responseBytes))
        harness.deliverResponse(responseBytes)
        val response: DeviceResponse = assertIs<TransferEvent.ResponseReceived>(harness.listener.awaitOutcome()).response

        val validity = response.documentsValidity.single()
        val trust = verifier.isDocumentTrusted(response.deviceResponse.documents.single(), checkTime)
        AgeDecision(
            ageOver18 = response.documentsClaims.single().claims[MDL_NAMESPACE]?.get("age_over_18") as Boolean?,
            issuerTrusted = trust.isTrusted,
            signaturesValid = validity.isIssuerSignatureValid && validity.isDeviceSignatureValid,
            dataIntact = validity.isDataIntegrityIntact,
        ).also { println("[age-decision] $it accepted=${it.accepted}") }
    }

    private fun mdl(
        ageOver18: Boolean?,
        signer: TestPki.Credential = issuer.documentSigner,
        tamper: Boolean = false,
    ): (ByteArray) -> ByteArray = { transcript ->
        MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOfNotNull(ageOver18?.let { Element(MDL_NAMESPACE, "age_over_18", it) }),
                documentSigner = signer,
                tamperElement = if (tamper) "age_over_18" else null,
            ),
            transcript,
        )
    }

    @Test
    fun `adult with a trusted mDL is accepted`() {
        val decision = verifyAge(mdl(ageOver18 = true))
        assertEquals(AgeDecision(ageOver18 = true, issuerTrusted = true, signaturesValid = true, dataIntact = true), decision)
        assertTrue(decision.accepted)
    }

    @Test
    fun `minor with a trusted mDL is refused`() {
        val decision = verifyAge(mdl(ageOver18 = false))
        assertEquals(false, decision.ageOver18)
        assertTrue(decision.issuerTrusted && decision.signaturesValid && decision.dataIntact)
        assertFalse(decision.accepted)
    }

    @Test
    fun `mDL from an untrusted issuer is refused`() {
        val rogue = TestPki.createIssuer(caCommonName = "Rogue IACA")
        val decision = verifyAge(mdl(ageOver18 = true, signer = rogue.documentSigner))
        assertEquals(true, decision.ageOver18)
        assertFalse(decision.issuerTrusted)
        assertTrue(decision.signaturesValid, "signatures are valid, the issuer just isn't trusted")
        assertFalse(decision.accepted)
    }

    @Test
    fun `minor who changed age_over_18 to true is refused`() {
        val decision = verifyAge(mdl(ageOver18 = false, tamper = true))
        assertEquals(true, decision.ageOver18, "the changed value is what arrives")
        assertFalse(decision.dataIntact, "but its digest no longer matches")
        assertFalse(decision.accepted)
    }

    @Test
    fun `mDL without age_over_18 is refused`() {
        // The case behind "Requested document is not available" on the phones: the mDL was
        // issued without the optional age_over_18 field.
        val decision = verifyAge(mdl(ageOver18 = null))
        assertNull(decision.ageOver18)
        assertFalse(decision.accepted)
    }
}
