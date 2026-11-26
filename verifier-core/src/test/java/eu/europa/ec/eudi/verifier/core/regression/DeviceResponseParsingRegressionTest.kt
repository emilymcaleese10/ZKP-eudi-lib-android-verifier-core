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
import eu.europa.ec.eudi.verifier.core.response.DeviceAuthMethod
import eu.europa.ec.eudi.verifier.core.response.DeviceResponse
import eu.europa.ec.eudi.verifier.core.response.ElementMsoResult
import eu.europa.ec.eudi.verifier.core.response.MsoValidity
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.PID_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.PID_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import org.junit.Rule
import java.time.Instant as JavaInstant
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * Valid DeviceResponses go through the real transfer manager and the real Multipaz parser, and
 * the library's public results ([DeviceResponse.documentsClaims], [DeviceResponse.documentsValidity])
 * are checked value by value.
 *
 * Upgrade risk covered: `DeviceResponseParser.parse()` becomes `suspend` in Multipaz 0.101 and
 * `setEphemeralReaderKey` takes an `AsymmetricKey`, so `TransferManagerImpl.onResponseReceived`
 * has to change. These tests confirm that parsing, value decoding and validity reporting are the
 * same afterwards.
 */
class DeviceResponseParsingRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val issuer = TestPki.createIssuer()
    private val logger = RecordingLogger().also { diagnostics.watch(it) }

    private fun parse(bytes: ByteArray, harness: TransferHarness = TransferHarness(logger = logger)): DeviceResponse {
        diagnostics.watch(harness.listener)
        diagnostics.attach("response (CBOR)", MdocFixtures.diagnostics(bytes))
        harness.engage()
        harness.deliverResponse(bytes)
        val outcome = harness.listener.awaitOutcome()
        assertIs<TransferEvent.ResponseReceived>(outcome, "expected a parsed response, got $outcome")
        return outcome.response
    }

    private val mdlElements = listOf(
        Element(MDL_NAMESPACE, "family_name", "Doe"),
        Element(MDL_NAMESPACE, "given_name", "Jane"),
        Element(MDL_NAMESPACE, "birth_date", MdocFixtures.fullDate("1990-05-15")),
        Element(MDL_NAMESPACE, "age_over_18", true),
        Element(MDL_NAMESPACE, "age_over_21", false),
        Element(MDL_NAMESPACE, "age_in_years", 35),
        Element(MDL_NAMESPACE, "issuing_country", "UT"),
        Element(MDL_NAMESPACE, "portrait", byteArrayOf(1, 2, 3, 4)),
        Element(
            MDL_NAMESPACE, "driving_privileges", listOf(
                mapOf(
                    "vehicle_category_code" to "B",
                    "issue_date" to MdocFixtures.fullDate("2020-01-01"),
                    "expiry_date" to MdocFixtures.fullDate("2030-01-01"),
                )
            )
        ),
    )

    @Test
    fun `valid mDL is reported as fully valid`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(elements = mdlElements, documentSigner = issuer.documentSigner),
            MdocFixtures.sessionTranscript(),
        )
        val response = parse(bytes)

        val validity = response.documentsValidity.single()
        assertEquals(MDL_DOCTYPE, validity.docType)
        assertTrue(validity.isIssuerSignatureValid, "issuer signature")
        assertTrue(validity.isDeviceSignatureValid, "device signature")
        assertTrue(validity.isDataIntegrityIntact, "digests")
        assertEquals(DeviceAuthMethod.ECDSA, validity.deviceAuthMethod)
        assertEquals(
            MsoValidity(
                signed = Instant.parse("2025-06-01T10:00:00Z"),
                validFrom = Instant.parse("2025-06-01T10:00:00Z"),
                validUntil = Instant.parse("2030-06-01T10:00:00Z"),
            ),
            validity.msoValidity
        )
        assertEquals(
            mdlElements.map { ElementMsoResult(it.namespace, it.identifier, digestMatched = true) }.toSet(),
            validity.elementMsoResults.toSet()
        )
        assertEquals(mdlElements.size, validity.elementMsoResults.size)
    }

    @Test
    fun `claims are decoded to the same Kotlin values`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(elements = mdlElements, documentSigner = issuer.documentSigner),
            MdocFixtures.sessionTranscript(),
        )
        val claims = parse(bytes).documentsClaims.single()
        assertEquals(MDL_DOCTYPE, claims.docType)
        assertEquals(setOf(MDL_NAMESPACE), claims.claims.keys)
        val mdl = claims.claims.getValue(MDL_NAMESPACE)

        assertEquals("Doe", mdl["family_name"])
        assertEquals("Jane", mdl["given_name"])
        assertEquals("1990-05-15", mdl["birth_date"], "full-date (tag 1004) decodes to its string")
        assertEquals(true, mdl["age_over_18"])
        assertEquals(false, mdl["age_over_21"])
        assertEquals(35, mdl["age_in_years"])
        assertEquals("UT", mdl["issuing_country"])
        assertContentEquals(byteArrayOf(1, 2, 3, 4), mdl["portrait"] as ByteArray)
        assertEquals(
            listOf(mapOf("vehicle_category_code" to "B", "issue_date" to "2020-01-01", "expiry_date" to "2030-01-01")),
            mdl["driving_privileges"]
        )
        assertEquals(mdlElements.map { it.identifier }.toSet(), mdl.keys)
    }

    @Test
    fun `CBOR value types map to the same Kotlin types`() {
        val elements = listOf(
            Element(MDL_NAMESPACE, "int32", 42),
            Element(MDL_NAMESPACE, "negative", -7),
            Element(MDL_NAMESPACE, "int64", 5_000_000_000L),
            Element(MDL_NAMESPACE, "float", 1.5),
            Element(MDL_NAMESPACE, "text", "hello"),
            Element(MDL_NAMESPACE, "null_value", null),
            Element(MDL_NAMESPACE, "tdate", MdocFixtures.tdate(JavaInstant.parse("2025-06-01T10:00:00Z"))),
            Element(MDL_NAMESPACE, "embedded", MdocFixtures.embeddedCbor(mapOf("k" to "v"))),
            Element(MDL_NAMESPACE, "array", listOf(1, "two", true)),
        )
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(elements = elements, documentSigner = issuer.documentSigner),
            MdocFixtures.sessionTranscript(),
        )
        val values = parse(bytes).documentsClaims.single().claims.getValue(MDL_NAMESPACE)

        assertEquals(42, values["int32"]); assertIs<Int>(values["int32"])
        assertEquals(-7, values["negative"])
        assertEquals(5_000_000_000L, values["int64"]); assertIs<Long>(values["int64"])
        assertEquals(1.5, values["float"]); assertIs<Double>(values["float"])
        assertEquals("hello", values["text"])
        assertTrue(values.containsKey("null_value")); assertNull(values["null_value"])
        assertEquals("2025-06-01T10:00:00Z", values["tdate"])
        assertEquals(mapOf("k" to "v"), values["embedded"], "tag-24 bstr is decoded")
        assertEquals(listOf(1, "two", true), values["array"])
    }

    @Test
    fun `several documents keep their order`() {
        val bytes = MdocFixtures.deviceResponse(
            listOf(
                MdocFixtures.DocumentSpec(
                    docType = MDL_DOCTYPE,
                    elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                    documentSigner = issuer.documentSigner,
                ),
                MdocFixtures.DocumentSpec(
                    docType = PID_DOCTYPE,
                    elements = listOf(Element(PID_NAMESPACE, "family_name", "Doe")),
                    documentSigner = issuer.documentSigner,
                ),
            ),
            MdocFixtures.sessionTranscript(),
        )
        val response = parse(bytes)
        assertEquals(listOf(MDL_DOCTYPE, PID_DOCTYPE), response.documentsClaims.map { it.docType })
        assertEquals(listOf(MDL_DOCTYPE, PID_DOCTYPE), response.documentsValidity.map { it.docType })
        assertTrue(response.documentsValidity.all { it.isIssuerSignatureValid && it.isDeviceSignatureValid && it.isDataIntegrityIntact })
        assertEquals("Doe", response.documentsClaims[1].claims.getValue(PID_NAMESPACE)["family_name"])
    }

    @Test
    fun `elements in several namespaces are grouped by namespace`() {
        val aamva = "org.iso.18013.5.1.aamva"
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(
                    Element(MDL_NAMESPACE, "family_name", "Doe"),
                    Element(aamva, "DHS_compliance", "F"),
                ),
                documentSigner = issuer.documentSigner,
            ),
            MdocFixtures.sessionTranscript(),
        )
        val response = parse(bytes)
        val claims = response.documentsClaims.single().claims
        assertEquals(setOf(MDL_NAMESPACE, aamva), claims.keys)
        assertEquals("F", claims.getValue(aamva)["DHS_compliance"])
        assertTrue(response.documentsValidity.single().isDataIntegrityIntact)
    }

    @Test
    fun `x5chain encoded as an array is accepted`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                documentSigner = issuer.documentSigner,
                x5chainAsArray = true,
            ),
            MdocFixtures.sessionTranscript(),
        )
        val validity = parse(bytes).documentsValidity.single()
        assertTrue(validity.isIssuerSignatureValid)
        assertTrue(validity.isDeviceSignatureValid)
    }

    @Test
    fun `response keeps the raw bytes it was parsed from`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                documentSigner = issuer.documentSigner,
            ),
            MdocFixtures.sessionTranscript(),
        )
        assertContentEquals(bytes, parse(bytes).deviceResponseBytes)
    }

    @Test
    fun `session is closed after a response and later transport events are ignored`() {
        val harness = TransferHarness(logger = logger)
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MDL_NAMESPACE, "age_over_18", true)),
                documentSigner = issuer.documentSigner,
            ),
            harness.sessionTranscript,
        )
        parse(bytes, harness)

        assertTrue(harness.disconnectCount >= 1, "transport should be disconnected after the response")
        val eventsBefore = harness.listener.events.size
        harness.transport.onDeviceConnected()
        assertEquals(eventsBefore, harness.listener.events.size, "listener is detached after the session ends")
    }

    @Test
    fun `parsed response is logged at debug level with its CBOR`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MDL_NAMESPACE, "family_name", "Doe")),
                documentSigner = issuer.documentSigner,
            ),
            MdocFixtures.sessionTranscript(),
        )
        parse(bytes)
        assertTrue(
            logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "ResponseReceived"),
            "TransferManager should log the received response. Log:\n${logger.dump()}"
        )
        assertTrue(
            logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "\"$MDL_DOCTYPE\""),
            "the logged response should include CBOR diagnostics (docType is visible at the top level)"
        )
    }
}
