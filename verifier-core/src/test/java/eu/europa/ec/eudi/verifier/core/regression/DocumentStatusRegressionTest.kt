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
import eu.europa.ec.eudi.statium.Status
import eu.europa.ec.eudi.verifier.core.EudiVerifier
import eu.europa.ec.eudi.verifier.core.EudiVerifierConfig
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.statium.DocumentStatusResolver
import eu.europa.ec.eudi.verifier.core.statium.SignatureVerificationError
import eu.europa.ec.eudi.verifier.core.statium.VerifyStatusListTokenSignatureX5c
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.MultipazLogs
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.StatusListFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.StatusListFixtures.StatusListServer
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import io.ktor.http.HttpStatusCode
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * Document status (revocation) through Token Status Lists, as the library resolves it:
 *
 * 1. `DocumentStatusResolverImpl` reads `status.status_list.{uri, idx}` from each document's MSO
 *    (Multipaz `Cbor` / `CoseSign1`).
 * 2. statium fetches the `statuslist+jwt` from `uri` (served here by Ktor's MockEngine).
 * 3. `VerifyStatusListTokenSignatureX5c` checks the JWT signature and that its x5c chain is
 *    trusted by the verifier's trust manager (Multipaz `X509CertChain.fromX5c`, `TrustManager`).
 *
 * Upgrade risk: all three Multipaz pieces change in 0.101 (`X509CertChain` gets new x5c options,
 * `TrustManager` becomes a class, `X509Cert` holds a `ByteString`).
 *
 * The real clock is used here (statium and the trust manager both validate against "now"), so
 * all certificates and tokens are created with validity around the current time.
 */
class DocumentStatusRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }
    private val documentIssuer = TestPki.createIssuer()
    private val statusIssuer = StatusListFixtures.createStatusIssuer()

    private val uri = "https://issuer.example/status/1"

    @AfterTest
    fun tearDown() = MultipazLogs.toStdout()

    private fun verifier(trusted: List<java.security.cert.X509Certificate>, configure: EudiVerifier.Builder.() -> Unit = {}) =
        EudiVerifier(mockk<Context>(relaxed = true), EudiVerifierConfig { configureLogging(Logger.LEVEL_DEBUG) }) {
            withLogger(this@DocumentStatusRegressionTest.logger)
            trustedCertificates(trusted)
            configure()
        }

    private fun signatureVerifier(trusted: List<java.security.cert.X509Certificate> = listOf(statusIssuer.ca.certificate)) =
        VerifyStatusListTokenSignatureX5c(verifier(trusted).trustManager, logger)

    private fun responseWithStatus(vararg refs: MdocFixtures.StatusReference?): DeviceResponse {
        val harness = TransferHarness(logger = logger)
        val bytes = MdocFixtures.deviceResponse(
            refs.map { ref ->
                MdocFixtures.DocumentSpec(
                    elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                    documentSigner = documentIssuer.documentSigner,
                    statusReference = ref,
                )
            },
            harness.sessionTranscript,
        )
        harness.engage()
        harness.deliverResponse(bytes)
        return assertIs<TransferEvent.ResponseReceived>(harness.listener.awaitOutcome()).response
    }

    private fun resolver(server: StatusListServer) = DocumentStatusResolver {
        verifySignature = signatureVerifier()
        ktorHttpClient = server.client
    }

    // ---- status-list token signature (VerifyStatusListTokenSignatureX5c) ----

    @Test
    fun `token signed by a trusted signer is accepted`() = runBlocking<Unit> {
        val jwt = StatusListFixtures.statusListJwt(uri, ByteArray(1), statusIssuer.documentSigner)
        val result = signatureVerifier().invoke(jwt, Clock.System.now())
        assertTrue(result.isSuccess, "error: ${result.exceptionOrNull()}\nlog:\n${logger.dump()}")
    }

    @Test
    fun `token signed by an untrusted signer is rejected`() = runBlocking<Unit> {
        val untrusted = StatusListFixtures.createStatusIssuer()
        val jwt = StatusListFixtures.statusListJwt(uri, ByteArray(1), untrusted.documentSigner)
        val result = signatureVerifier().invoke(jwt, Clock.System.now())
        assertIs<SignatureVerificationError>(result.exceptionOrNull())
        assertTrue(logger.hasMessage(Logger.LEVEL_ERROR, "StatusListSignature", "Not Trusted"), logger.dump())
    }

    @Test
    fun `token without x5c is rejected`() = runBlocking<Unit> {
        val jwt = StatusListFixtures.statusListJwt(uri, ByteArray(1), statusIssuer.documentSigner, includeX5c = false)
        val result = signatureVerifier().invoke(jwt, Clock.System.now())
        val error = assertIs<IllegalStateException>(result.exceptionOrNull())
        assertTrue(error.message.orEmpty().contains("Missing x5c"), "message: ${error.message}")
    }

    @Test
    fun `token with a modified payload is rejected`() = runBlocking<Unit> {
        val jwt = StatusListFixtures.statusListJwt(uri, ByteArray(1), statusIssuer.documentSigner)
        val (h, _, s) = jwt.split(".")
        val otherPayload = StatusListFixtures.statusListJwt("https://evil.example/status", ByteArray(1), statusIssuer.documentSigner)
            .split(".")[1]
        val result = signatureVerifier().invoke("$h.$otherPayload.$s", Clock.System.now())
        assertIs<SignatureVerificationError>(result.exceptionOrNull())
    }

    // ---- full status resolution ----

    @Test
    fun `valid and revoked documents resolve to Valid and Invalid`() = runBlocking<Unit> {
        val statuses = StatusListFixtures.packOneBitStatuses(size = 16, invalidIndices = setOf(5))
        val server = StatusListServer(mapOf(uri to StatusListFixtures.statusListJwt(uri, statuses, statusIssuer.documentSigner)))
        val response = responseWithStatus(
            MdocFixtures.StatusReference(uri, index = 3),
            MdocFixtures.StatusReference(uri, index = 5),
        )

        val results = resolver(server).resolveStatus(response)

        assertEquals(2, results.size)
        assertEquals(Status.Valid, results[0].getOrThrow())
        assertEquals(Status.Invalid, results[1].getOrThrow())
        assertTrue(server.requestedUrls.all { it.startsWith(uri) }, "requested: ${server.requestedUrls}")
    }

    @Test
    fun `verifier delegates status resolution to the configured resolver`() = runBlocking<Unit> {
        val statuses = StatusListFixtures.packOneBitStatuses(size = 8, invalidIndices = setOf(0))
        val server = StatusListServer(mapOf(uri to StatusListFixtures.statusListJwt(uri, statuses, statusIssuer.documentSigner)))
        val verifier = verifier(listOf(statusIssuer.ca.certificate)) { withDocumentStatusResolver(resolver(server)) }

        val results = verifier.resolveStatus(responseWithStatus(MdocFixtures.StatusReference(uri, index = 0)))
        assertEquals(Status.Invalid, results.single().getOrThrow())
    }

    @Test
    fun `document without a status reference gives a failed result, not an exception`() = runBlocking<Unit> {
        val server = StatusListServer(emptyMap())
        val results = resolver(server).resolveStatus(responseWithStatus(null))
        assertTrue(results.single().isFailure)
        assertTrue(server.requestedUrls.isEmpty(), "nothing should be fetched")
    }

    @Test
    fun `untrusted status list signer gives a failed result`() = runBlocking<Unit> {
        val untrusted = StatusListFixtures.createStatusIssuer()
        val server = StatusListServer(mapOf(uri to StatusListFixtures.statusListJwt(uri, ByteArray(2), untrusted.documentSigner)))
        val result = resolver(server).resolveStatus(responseWithStatus(MdocFixtures.StatusReference(uri, 1))).single()
        assertTrue(result.isFailure)
        assertTrue(
            generateSequence(result.exceptionOrNull()) { it.cause }.any { it is SignatureVerificationError },
            "expected SignatureVerificationError in the cause chain: ${result.exceptionOrNull()?.stackTraceToString()}"
        )
    }

    @Test
    fun `expired status list token gives a failed result`() = runBlocking<Unit> {
        val jwt = StatusListFixtures.statusListJwt(
            uri, ByteArray(2), statusIssuer.documentSigner,
            issuedAt = java.time.Instant.now().minusSeconds(7200),
            expiresAt = java.time.Instant.now().minusSeconds(3600),
        )
        val result = resolver(StatusListServer(mapOf(uri to jwt)))
            .resolveStatus(responseWithStatus(MdocFixtures.StatusReference(uri, 1))).single()
        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull()?.message.orEmpty().contains("expired"), "error: ${result.exceptionOrNull()}")
    }

    @Test
    fun `status list server error gives a failed result`() = runBlocking<Unit> {
        val server = StatusListServer(emptyMap(), failWith = HttpStatusCode.InternalServerError)
        val result = resolver(server).resolveStatus(responseWithStatus(MdocFixtures.StatusReference(uri, 1))).single()
        assertTrue(result.isFailure)
    }

    @Test
    fun `response bytes without documents are rejected`() {
        val response = DeviceResponse(
            deviceResponse = mockk(relaxed = true),
            deviceResponseBytes = MdocFixtures.cbor(mapOf("version" to "1.0", "status" to 0)).EncodeToBytes(),
        )
        val error = assertFailsWith<IllegalArgumentException> {
            runBlocking { resolver(StatusListServer(emptyMap())).resolveStatus(response) }
        }
        assertTrue(error.message.orEmpty().contains("missing 'documents'"), "message: ${error.message}")
    }
}
