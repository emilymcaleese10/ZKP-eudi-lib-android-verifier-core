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
import eu.europa.ec.eudi.verifier.core.testsupport.DiagnosticsRule
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures
import eu.europa.ec.eudi.verifier.core.testsupport.MdocFixtures.Element
import eu.europa.ec.eudi.verifier.core.testsupport.TestPki
import org.junit.Rule
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Checks the test oracle itself: [MdocFixtures] must produce ISO 18013-5 structures. If these
 * fail, the other regression tests' failures say nothing about the library.
 *
 * Only the upokecenter CBOR library is used to inspect the output (no Multipaz).
 */
class MdocFixturesSelfTest {

    @get:Rule
    val diagnostics = DiagnosticsRule()

    private val issuer = TestPki.createIssuer()

    @Test
    fun `device response has ISO top-level structure`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MdocFixtures.MDL_NAMESPACE, "age_over_18", true)),
                documentSigner = issuer.documentSigner,
            ),
            MdocFixtures.sessionTranscript(),
        )
        diagnostics.attach("response (CBOR)", MdocFixtures.diagnostics(bytes))

        val root = CBORObject.DecodeFromBytes(bytes)
        assertEquals("1.0", root["version"].AsString())
        assertEquals(0, root["status"].AsInt32())
        val doc = root["documents"][0]
        assertEquals(MdocFixtures.MDL_DOCTYPE, doc["docType"].AsString())

        val issuerAuth = doc["issuerSigned"]["issuerAuth"]
        assertEquals(CBORType.Array, issuerAuth.type)
        assertEquals(4, issuerAuth.size(), "COSE_Sign1 has 4 parts")
        assertContentEquals(issuer.documentSigner.certificate.encoded, issuerAuth[1][CBORObject.FromObject(33)].GetByteString())
        assertEquals(64, issuerAuth[3].GetByteString().size, "ES256 signature is raw r||s")

        val deviceAuth = doc["deviceSigned"]["deviceAuth"]["deviceSignature"]
        assertTrue(deviceAuth[2].isNull, "device signature payload is detached")
    }

    @Test
    fun `MSO digest matches the tag-24 encoded issuer signed item`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(
                    Element(MdocFixtures.MDL_NAMESPACE, "family_name", "Doe"),
                    Element(MdocFixtures.MDL_NAMESPACE, "age_over_18", true),
                ),
                documentSigner = issuer.documentSigner,
            ),
            MdocFixtures.sessionTranscript(),
        )
        val doc = CBORObject.DecodeFromBytes(bytes)["documents"][0]
        val mso = CBORObject.DecodeFromBytes(
            CBORObject.DecodeFromBytes(doc["issuerSigned"]["issuerAuth"][2].GetByteString()).GetByteString()
        )
        assertEquals(MdocFixtures.MDL_DOCTYPE, mso["docType"].AsString())
        assertEquals("SHA-256", mso["digestAlgorithm"].AsString())

        val items = doc["issuerSigned"]["nameSpaces"][MdocFixtures.MDL_NAMESPACE]
        val digests = mso["valueDigests"][MdocFixtures.MDL_NAMESPACE]
        for (i in 0 until items.size()) {
            val item = items[i]
            assertTrue(item.HasMostOuterTag(24), "IssuerSignedItemBytes must be tag 24")
            val digestId = CBORObject.DecodeFromBytes(item.GetByteString())["digestID"].AsInt32()
            val expected = MessageDigest.getInstance("SHA-256").digest(item.EncodeToBytes())
            assertContentEquals(expected, digests[CBORObject.FromObject(digestId)].GetByteString())
        }
    }

    @Test
    fun `tampered element no longer matches its digest`() {
        val bytes = MdocFixtures.deviceResponse(
            MdocFixtures.DocumentSpec(
                elements = listOf(Element(MdocFixtures.MDL_NAMESPACE, "age_over_18", false)),
                documentSigner = issuer.documentSigner,
                tamperElement = "age_over_18",
            ),
            MdocFixtures.sessionTranscript(),
        )
        val doc = CBORObject.DecodeFromBytes(bytes)["documents"][0]
        val item = doc["issuerSigned"]["nameSpaces"][MdocFixtures.MDL_NAMESPACE][0]
        assertEquals(true, CBORObject.DecodeFromBytes(item.GetByteString())["elementValue"].AsBoolean())
        val mso = CBORObject.DecodeFromBytes(
            CBORObject.DecodeFromBytes(doc["issuerSigned"]["issuerAuth"][2].GetByteString()).GetByteString()
        )
        val digest = mso["valueDigests"][MdocFixtures.MDL_NAMESPACE][CBORObject.FromObject(0)].GetByteString()
        val actual = MessageDigest.getInstance("SHA-256").digest(item.EncodeToBytes())
        assertTrue(!digest.contentEquals(actual))
    }
}
