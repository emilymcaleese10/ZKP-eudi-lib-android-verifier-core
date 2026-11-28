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
package eu.europa.ec.eudi.verifier.core.request

import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.zkp.ZkConfig
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.mdoc.request.DeviceRequestGenerator
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.request.RequestedClaim
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Instant
import org.multipaz.mdoc.request.DeviceRequest as MultipazDeviceRequest

/**
 * DeviceRequestEncoder, checked by parsing its output the way wallet-core does
 * (org.multipaz.mdoc.request.DeviceRequest.fromDataItem).
 */
class DeviceRequestEncoderTest {

    private val transcript = MdocFixtures.sessionTranscript("encoder")

    private class FakeZkSystem : ZkSystem {
        override val name: String = "longfellow-libzk-v1"
        override val systemSpecs: List<ZkSystemSpec> = listOf(
            spec("spec_1", hash = "h1", attributes = 1L),
            spec("spec_2", hash = "h2", attributes = 2L),
        )
        override fun generateProof(
            zkSystemSpec: ZkSystemSpec,
            document: MdocDocument,
            sessionTranscript: DataItem,
            timestamp: Instant,
        ): ZkDocument = throw NotImplementedError()
        override fun verifyProof(zkDocument: ZkDocument, zkSystemSpec: ZkSystemSpec, sessionTranscript: DataItem) =
            throw NotImplementedError()
        override fun getMatchingSystemSpec(
            zkSystemSpecs: List<ZkSystemSpec>,
            requestedClaims: List<RequestedClaim>,
        ): ZkSystemSpec? = null

        companion object {
            fun spec(id: String, hash: String, attributes: Long) =
                ZkSystemSpec(id = id, system = "longfellow-libzk-v1").apply {
                    addParam("version", 7L)
                    addParam("circuit_hash", hash)
                    addParam("num_attributes", attributes)
                }
        }
    }

    private val zkConfig = ZkConfig(ZkSystemRepository().add(FakeZkSystem()))

    private fun pidAgeRequest(zkProof: ZkProofRequest?) = DocRequest(
        MdocFixtures.PID_DOCTYPE,
        mapOf(MdocFixtures.PID_NAMESPACE to mapOf("age_over_18" to false)),
        null,
        zkProof = zkProof,
    )

    private fun encode(request: DeviceRequest, config: ZkConfig? = zkConfig): ByteArray =
        runBlocking { DeviceRequestEncoder.encode(request, transcript, config) }

    private fun parse(bytes: ByteArray) = MultipazDeviceRequest.fromDataItem(Cbor.decode(bytes))

    @Test
    fun `ZK request uses version 1_1 and carries the advertised specs`() {
        val parsed = parse(encode(DeviceRequest(listOf(pidAgeRequest(ZkProofRequest(required = true))))))
        assertEquals("1.1", parsed.version)
        assertEquals(1, parsed.docRequests.size)
        val zkRequest = assertNotNull(parsed.docRequests[0].docRequestInfo?.zkRequest)
        assertEquals(true, zkRequest.zkRequired)
        assertEquals(listOf("spec_1", "spec_2"), zkRequest.systemSpecs.map { it.id })
        val first = zkRequest.systemSpecs[0]
        assertEquals("h1", first.getParam<String>("circuit_hash"))
        assertEquals(1L, first.getParam<Long>("num_attributes"))
        assertEquals(7L, first.getParam<Long>("version"))
        assertEquals(2L, zkRequest.systemSpecs[1].getParam<Long>("num_attributes"))
    }

    @Test
    fun `required false is encoded as zkRequired false`() {
        val parsed = parse(encode(DeviceRequest(listOf(pidAgeRequest(ZkProofRequest(required = false))))))
        assertEquals(false, parsed.docRequests[0].docRequestInfo?.zkRequest?.zkRequired)
    }

    @Test
    fun `only documents that ask for a proof carry a zkRequest`() {
        val mdl = DocRequest(MdocFixtures.MDL_DOCTYPE, mapOf(MdocFixtures.MDL_NAMESPACE to mapOf("family_name" to false)), null)
        val parsed = parse(encode(DeviceRequest(listOf(pidAgeRequest(ZkProofRequest()), mdl))))
        assertEquals(2, parsed.docRequests.size)
        assertNotNull(parsed.docRequests[0].docRequestInfo?.zkRequest)
        assertEquals(MdocFixtures.MDL_DOCTYPE, parsed.docRequests[1].docType)
        assertNull(parsed.docRequests[1].docRequestInfo?.zkRequest)
    }

    @Test
    fun `non-ZK request is byte-identical to the legacy generator`() {
        val request = DeviceRequest(listOf(pidAgeRequest(zkProof = null)))
        val legacy = DeviceRequestGenerator(transcript).apply {
            runBlocking {
                addDocumentRequest(
                    docType = MdocFixtures.PID_DOCTYPE,
                    itemsToRequest = request.docRequests[0].itemsRequest,
                    readerKeyCertificateChain = null,
                    requestInfo = null,
                    readerKey = null,
                    signatureAlgorithm = Algorithm.UNSET,
                )
            }
        }.generate()
        val encoded = encode(request, config = null)
        assertContentEquals(legacy, encoded)
        assertEquals("1.0", parse(encoded).version)
    }

    @Test
    fun `ZK requested without ZK configured fails`() {
        assertFailsWith<IllegalStateException> {
            encode(DeviceRequest(listOf(pidAgeRequest(ZkProofRequest()))), config = null)
        }
    }

    @Test
    fun `ZK requested with an empty repository fails`() {
        assertFailsWith<IllegalStateException> {
            encode(DeviceRequest(listOf(pidAgeRequest(ZkProofRequest()))), config = ZkConfig(ZkSystemRepository()))
        }
    }
}
