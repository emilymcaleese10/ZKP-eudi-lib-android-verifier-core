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

import com.upokecenter.cbor.CBORObject
import com.upokecenter.cbor.CBORType
import eu.europa.ec.eudi.verifier.core.logging.Logger
import eu.europa.ec.eudi.verifier.core.request.DeviceRequest
import eu.europa.ec.eudi.verifier.core.request.DocRequest
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.MDL_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.PID_DOCTYPE
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.PID_NAMESPACE
import eu.europa.ec.eudi.verifier.core.testsupport.RecordingLogger
import eu.europa.ec.eudi.verifier.core.testsupport.TransferHarness
import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import org.junit.Rule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Requests built by the real `TransferManagerImpl.sendRequest` and the real Multipaz
 * `DeviceRequestGenerator` (the existing unit test mocks the generator). The bytes handed to the
 * transport are decoded with the independent upokecenter CBOR library and checked against
 * ISO 18013-5 §8.3.2.1.2.1:
 *
 * DeviceRequest = { "version": "1.0", "docRequests": [+ DocRequest] }
 * DocRequest    = { "itemsRequest": #6.24(bstr .cbor ItemsRequest), ? "readerAuth": COSE_Sign1 }
 * ItemsRequest  = { "docType": tstr, "nameSpaces": { tstr => { tstr => bool } } }
 *
 * Upgrade risk: `addDocumentRequest` becomes `suspend` in Multipaz 0.101, so `sendRequest` has to
 * change. A wrong change shows up as a missing doc request, a changed intent-to-retain flag, or no
 * bytes reaching the transport.
 */
class DeviceRequestEncodingRegressionTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val logger = RecordingLogger().also { diagnostics.watch(it) }

    private fun encode(request: DeviceRequest): CBORObject {
        val harness = TransferHarness(logger = logger)
        diagnostics.watch(harness.listener)
        harness.engage()
        val bytes = harness.send(request)
        diagnostics.attach("request (CBOR)", MdocFixtures.diagnostics(bytes))
        harness.listener.await<TransferEvent.RequestSent>()
        return CBORObject.DecodeFromBytes(bytes)
    }

    private fun itemsRequest(docRequest: CBORObject): CBORObject {
        val tagged = docRequest["itemsRequest"]
        assertTrue(tagged.HasMostOuterTag(24), "itemsRequest must be #6.24(bstr)")
        return CBORObject.DecodeFromBytes(tagged.GetByteString())
    }

    private fun CBORObject.boolMap(): Map<String, Boolean> =
        keys.associate { it.AsString() to this[it].AsBoolean() }

    private val ageRequest = DeviceRequest(
        listOf(
            DocRequest(
                docType = MDL_DOCTYPE,
                itemsRequest = mapOf(MDL_NAMESPACE to mapOf("age_over_18" to false)),
                readerAuthCertificate = null,
            )
        )
    )

    @Test
    fun `age over 18 request has the ISO structure`() {
        val root = encode(ageRequest)

        assertEquals("1.0", root["version"].AsString())
        val docRequests = root["docRequests"]
        assertEquals(CBORType.Array, docRequests.type)
        assertEquals(1, docRequests.size())

        val items = itemsRequest(docRequests[0])
        assertEquals(MDL_DOCTYPE, items["docType"].AsString())
        assertEquals(setOf(MDL_NAMESPACE), items["nameSpaces"].keys.map { it.AsString() }.toSet())
        assertEquals(mapOf("age_over_18" to false), items["nameSpaces"][MDL_NAMESPACE].boolMap())
    }

    @Test
    fun `request carries no reader authentication`() {
        // The library always passes readerKey = null today. Reader auth will be needed later;
        // until then this pins the current behaviour.
        val docRequest = encode(ageRequest)["docRequests"][0]
        assertFalse(docRequest.ContainsKey("readerAuth"), "readerAuth present: $docRequest")
    }

    @Test
    fun `intent to retain flags are preserved per element`() {
        val request = DeviceRequest(
            listOf(
                DocRequest(
                    MDL_DOCTYPE,
                    mapOf(
                        MDL_NAMESPACE to mapOf(
                            "family_name" to true,
                            "given_name" to false,
                            "portrait" to true,
                            "age_over_18" to false,
                        )
                    ),
                    null,
                )
            )
        )
        val items = itemsRequest(encode(request)["docRequests"][0])
        assertEquals(
            mapOf("family_name" to true, "given_name" to false, "portrait" to true, "age_over_18" to false),
            items["nameSpaces"][MDL_NAMESPACE].boolMap()
        )
    }

    @Test
    fun `several doc requests and namespaces are all encoded in order`() {
        val aamva = "org.iso.18013.5.1.aamva"
        val request = DeviceRequest(
            listOf(
                DocRequest(
                    MDL_DOCTYPE,
                    mapOf(
                        MDL_NAMESPACE to mapOf("age_over_18" to false),
                        aamva to mapOf("DHS_compliance" to false),
                    ),
                    null,
                ),
                DocRequest(PID_DOCTYPE, mapOf(PID_NAMESPACE to mapOf("age_over_18" to false)), null),
            )
        )
        val docRequests = encode(request)["docRequests"]
        assertEquals(2, docRequests.size())

        val mdl = itemsRequest(docRequests[0])
        assertEquals(MDL_DOCTYPE, mdl["docType"].AsString())
        assertEquals(setOf(MDL_NAMESPACE, aamva), mdl["nameSpaces"].keys.map { it.AsString() }.toSet())
        assertEquals(mapOf("DHS_compliance" to false), mdl["nameSpaces"][aamva].boolMap())

        val pid = itemsRequest(docRequests[1])
        assertEquals(PID_DOCTYPE, pid["docType"].AsString())
        assertEquals(mapOf("age_over_18" to false), pid["nameSpaces"][PID_NAMESPACE].boolMap())
    }

    @Test
    fun `sending a request emits RequestSent and logs the encoded request`() {
        encode(ageRequest)
        assertTrue(logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "About to send Document Request"), logger.dump())
        assertTrue(logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "Request Doc"), logger.dump())
        assertTrue(
            logger.hasMessage(Logger.LEVEL_DEBUG, "TransferManager", "\"docRequests\""),
            "the request log should contain CBOR diagnostics. Log:\n${logger.dump()}"
        )
    }

    @Test
    fun `request sent before engagement is ignored without error`() {
        // Current behaviour: no transport session yet, so nothing is sent and no event fires.
        val harness = TransferHarness(logger = logger)
        harness.manager.addListener(harness.listener)
        harness.manager.sendRequest(ageRequest)
        assertTrue(harness.sentRequests.isEmpty())
        assertTrue(harness.listener.events.isEmpty(), "events: ${harness.listener.history()}")
    }
}
