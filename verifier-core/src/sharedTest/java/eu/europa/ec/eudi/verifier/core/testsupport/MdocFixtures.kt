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
package eu.europa.ec.eudi.verifier.core.testsupport

import com.upokecenter.cbor.CBORObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Builds ISO/IEC 18013-5 mdoc DeviceResponse bytes for tests.
 *
 * Only the JDK, BouncyCastle (see [TestPki]) and the upokecenter CBOR library are used here,
 * never Multipaz. That keeps the fixtures independent of the library under test: they compile
 * and produce the same structures before and after a Multipaz upgrade, so any change in
 * verifier behaviour comes from the library, not from the fixtures.
 *
 * Device authentication uses ECDSA (deviceSignature), so the verifier does not need the
 * ephemeral reader key to check it.
 */
object MdocFixtures {

    const val MDL_DOCTYPE = "org.iso.18013.5.1.mDL"
    const val MDL_NAMESPACE = "org.iso.18013.5.1"
    const val PID_DOCTYPE = "eu.europa.ec.eudi.pid.1"
    const val PID_NAMESPACE = "eu.europa.ec.eudi.pid.1"

    private const val COSE_ALG_LABEL = 1
    private const val COSE_ALG_ES256 = -7
    private const val COSE_X5CHAIN_LABEL = 33

    private val random = SecureRandom()

    /** One issuer-signed data element. [value] may be a [CBORObject] or anything CBOR can encode. */
    data class Element(val namespace: String, val identifier: String, val value: Any?)

    /** MSO validityInfo. Second precision, because tdate strings carry no fractions here. */
    data class Validity(
        val signed: Instant = Instant.parse("2025-06-01T10:00:00Z"),
        val validFrom: Instant = Instant.parse("2025-06-01T10:00:00Z"),
        val validUntil: Instant = Instant.parse("2030-06-01T10:00:00Z"),
    )

    /** Token Status List reference embedded in the MSO ("status" → "status_list"). */
    data class StatusReference(val uri: String, val index: Int)

    /**
     * Describes one Document in the DeviceResponse. The defaults give a valid document;
     * each flag introduces one specific defect so a test can check how the verifier reports it.
     */
    data class DocumentSpec(
        val docType: String = MDL_DOCTYPE,
        val elements: List<Element>,
        /** Document signer whose certificate goes into x5chain and whose key signs issuerAuth. */
        val documentSigner: TestPki.Credential,
        val deviceKey: KeyPair = TestPki.newEcKeyPair(),
        val validity: Validity = Validity(),
        /** Extra certificates appended to x5chain after the DS certificate. */
        val extraChainCertificates: List<X509Certificate> = emptyList(),
        /** Encode x5chain as an array even when it holds one certificate (both forms are valid). */
        val x5chainAsArray: Boolean = false,
        val statusReference: StatusReference? = null,
        // ---- defects ----
        /** Element identifier whose value is changed after its digest was computed. */
        val tamperElement: String? = null,
        /** Element identifier that gets no digest in the MSO. */
        val omitDigestFor: String? = null,
        /** Flip a byte of the issuerAuth signature. */
        val corruptIssuerSignature: Boolean = false,
        /** Sign DeviceAuthentication with this key instead of [deviceKey]. */
        val deviceAuthSigningKey: KeyPair? = null,
        /** docType written into the MSO (defaults to [docType]). */
        val msoDocType: String? = null,
    )

    /**
     * A SessionTranscript-shaped CBOR array: [DeviceEngagementBytes, EReaderKeyBytes, Handover].
     * Different [seed] values give different transcripts (used to check that a device signature
     * is bound to the session).
     */
    fun sessionTranscript(seed: String = "session-1"): ByteArray =
        CBORObject.NewArray()
            .Add(tag24(CBORObject.NewMap().Add("seed", seed).EncodeToBytes()))
            .Add(tag24(CBORObject.NewMap().Add("eReaderKey", seed).EncodeToBytes()))
            .Add(CBORObject.Null)
            .EncodeToBytes()

    fun deviceResponse(
        documents: List<DocumentSpec>,
        sessionTranscript: ByteArray,
        version: String = "1.0",
        status: Int = 0,
    ): ByteArray {
        val docs = CBORObject.NewArray()
        documents.forEach { docs.Add(document(it, sessionTranscript)) }
        return CBORObject.NewMap()
            .Add("version", version)
            .Add("documents", docs)
            .Add("status", status)
            .EncodeToBytes()
    }

    fun deviceResponse(
        document: DocumentSpec,
        sessionTranscript: ByteArray,
    ): ByteArray = deviceResponse(listOf(document), sessionTranscript)

    /** One Document (the element of DeviceResponse.documents) as CBOR bytes, e.g. for MdocDocument.fromDataItem. */
    fun documentBytes(spec: DocumentSpec, sessionTranscript: ByteArray): ByteArray =
        document(spec, sessionTranscript).EncodeToBytes()

    /** CBOR diagnostic notation, for test logs and failure reports. */
    fun diagnostics(bytes: ByteArray): String =
        runCatching { CBORObject.DecodeFromBytes(bytes).toString() }
            .getOrElse { "<not valid CBOR: ${it.message}> ${bytes.toHex()}" }

    // ---- value helpers ----

    /** ISO full-date (tag 1004), e.g. birth_date "2000-01-01". */
    fun fullDate(date: String): CBORObject = CBORObject.FromObjectAndTag(date, 1004)

    /** RFC 3339 date-time (tag 0). */
    fun tdate(instant: Instant): CBORObject = CBORObject.FromObjectAndTag(instant.toString(), 0)

    /** A bstr with tag 24 carrying embedded CBOR. */
    fun embeddedCbor(value: Any?): CBORObject = tag24(cbor(value).EncodeToBytes())

    fun cbor(value: Any?): CBORObject = when (value) {
        null -> CBORObject.Null
        is CBORObject -> value
        is List<*> -> CBORObject.NewArray().also { arr -> value.forEach { arr.Add(cbor(it)) } }
        is Map<*, *> -> CBORObject.NewMap().also { map ->
            value.forEach { (k, v) -> map.Add(cbor(k), cbor(v)) }
        }
        else -> CBORObject.FromObject(value)
    }

    // ---- structure builders ----

    private fun document(spec: DocumentSpec, sessionTranscript: ByteArray): CBORObject {
        val namespacesOut = CBORObject.NewMap()
        val valueDigests = CBORObject.NewMap()

        spec.elements.groupBy { it.namespace }.forEach { (namespace, elements) ->
            val itemsOut = CBORObject.NewArray()
            val digestsOut = CBORObject.NewMap()
            elements.forEachIndexed { digestId, element ->
                val randomBytes = ByteArray(16).also { random.nextBytes(it) }
                val signedItem = issuerSignedItemBytes(digestId, randomBytes, element.identifier, element.value)
                if (element.identifier != spec.omitDigestFor) {
                    digestsOut.Add(digestId, sha256(signedItem.EncodeToBytes()))
                }
                val sentItem = if (element.identifier == spec.tamperElement) {
                    issuerSignedItemBytes(digestId, randomBytes, element.identifier, tamperedValue(element.value))
                } else {
                    signedItem
                }
                itemsOut.Add(sentItem)
            }
            namespacesOut.Add(namespace, itemsOut)
            valueDigests.Add(namespace, digestsOut)
        }

        val deviceKeyInfo = CBORObject.NewMap().Add("deviceKey", coseKey(spec.deviceKey.public as ECPublicKey))
        val validityInfo = CBORObject.NewMap()
            .Add("signed", tdate(spec.validity.signed))
            .Add("validFrom", tdate(spec.validity.validFrom))
            .Add("validUntil", tdate(spec.validity.validUntil))
        val mso = CBORObject.NewMap()
            .Add("version", "1.0")
            .Add("digestAlgorithm", "SHA-256")
            .Add("valueDigests", valueDigests)
            .Add("deviceKeyInfo", deviceKeyInfo)
            .Add("docType", spec.msoDocType ?: spec.docType)
            .Add("validityInfo", validityInfo)
        spec.statusReference?.let { ref ->
            mso.Add(
                "status",
                CBORObject.NewMap().Add(
                    "status_list",
                    CBORObject.NewMap().Add("idx", ref.index).Add("uri", ref.uri)
                )
            )
        }

        val chain = listOf(spec.documentSigner.certificate) + spec.extraChainCertificates
        val x5chain = if (chain.size == 1 && !spec.x5chainAsArray) {
            CBORObject.FromObject(chain.single().encoded)
        } else {
            CBORObject.NewArray().also { arr -> chain.forEach { arr.Add(CBORObject.FromObject(it.encoded)) } }
        }
        val msoPayload = tag24(mso.EncodeToBytes()).EncodeToBytes()
        val issuerAuth = coseSign1(
            payload = msoPayload,
            detachedPayload = false,
            unprotected = CBORObject.NewMap().Add(COSE_X5CHAIN_LABEL, x5chain),
            signingKey = spec.documentSigner.keyPair.private,
            corruptSignature = spec.corruptIssuerSignature,
        )

        val issuerSigned = CBORObject.NewMap()
            .Add("nameSpaces", namespacesOut)
            .Add("issuerAuth", issuerAuth)

        val deviceNameSpacesBytes = tag24(CBORObject.NewMap().EncodeToBytes())
        val deviceAuthenticationBytes = deviceAuthenticationBytes(
            sessionTranscript, spec.docType, deviceNameSpacesBytes
        )
        val deviceSignature = coseSign1(
            payload = deviceAuthenticationBytes,
            detachedPayload = true,
            unprotected = CBORObject.NewMap(),
            signingKey = (spec.deviceAuthSigningKey ?: spec.deviceKey).private,
        )
        val deviceSigned = CBORObject.NewMap()
            .Add("nameSpaces", deviceNameSpacesBytes)
            .Add("deviceAuth", CBORObject.NewMap().Add("deviceSignature", deviceSignature))

        return CBORObject.NewMap()
            .Add("docType", spec.docType)
            .Add("issuerSigned", issuerSigned)
            .Add("deviceSigned", deviceSigned)
    }

    /** IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem). */
    private fun issuerSignedItemBytes(digestId: Int, randomBytes: ByteArray, identifier: String, value: Any?): CBORObject =
        tag24(
            CBORObject.NewMap()
                .Add("digestID", digestId)
                .Add("random", randomBytes)
                .Add("elementIdentifier", identifier)
                .Add("elementValue", cbor(value))
                .EncodeToBytes()
        )

    private fun tamperedValue(original: Any?): Any? = when (original) {
        is Boolean -> !original
        is String -> "$original-TAMPERED"
        is Int -> original + 1
        else -> "TAMPERED"
    }

    /**
     * DeviceAuthenticationBytes = #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript,
     * DocType, DeviceNameSpacesBytes]). The transcript is copied in byte for byte (as ISO
     * requires and as the verifier does), so it is concatenated by hand rather than re-encoded.
     */
    private fun deviceAuthenticationBytes(
        sessionTranscript: ByteArray,
        docType: String,
        deviceNameSpacesBytes: CBORObject,
    ): ByteArray {
        val inner = ByteArrayOutputStream().apply {
            write(0x84) // array(4)
            write(CBORObject.FromObject("DeviceAuthentication").EncodeToBytes())
            write(sessionTranscript)
            write(CBORObject.FromObject(docType).EncodeToBytes())
            write(deviceNameSpacesBytes.EncodeToBytes())
        }.toByteArray()
        return tag24(inner).EncodeToBytes()
    }

    /** COSE_Sign1 (untagged, as in ISO 18013-5) with alg ES256 in the protected header. */
    private fun coseSign1(
        payload: ByteArray,
        detachedPayload: Boolean,
        unprotected: CBORObject,
        signingKey: PrivateKey,
        corruptSignature: Boolean = false,
    ): CBORObject {
        val protectedBytes = CBORObject.NewMap().Add(COSE_ALG_LABEL, COSE_ALG_ES256).EncodeToBytes()
        val sigStructure = CBORObject.NewArray()
            .Add("Signature1")
            .Add(protectedBytes)
            .Add(ByteArray(0))
            .Add(payload)
            .EncodeToBytes()
        // Android has no SHA256withECDSAinP1363Format, so sign in DER and convert to raw r||s.
        val derSignature = Signature.getInstance("SHA256withECDSA").run {
            initSign(signingKey)
            update(sigStructure)
            sign()
        }
        val signature = derToRawEcdsa(derSignature)
        if (corruptSignature) signature[signature.size / 2] = (signature[signature.size / 2].toInt() xor 0x01).toByte()
        return CBORObject.NewArray()
            .Add(protectedBytes)
            .Add(unprotected)
            .Add(if (detachedPayload) CBORObject.Null else CBORObject.FromObject(payload))
            .Add(signature)
    }

    /** COSE_Key for an EC2 P-256 public key: {1: 2, -1: 1, -2: x, -3: y}. */
    private fun coseKey(key: ECPublicKey): CBORObject =
        CBORObject.NewMap()
            .Add(1, 2)
            .Add(-1, 1)
            .Add(-2, key.w.affineX.toFixedBytes(32))
            .Add(-3, key.w.affineY.toFixedBytes(32))

    private fun tag24(bytes: ByteArray): CBORObject = CBORObject.FromObjectAndTag(bytes, 24)

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /**
     * Converts a DER ECDSA signature, SEQUENCE { INTEGER r, INTEGER s }, to raw r || s with each
     * value left-padded to 32 bytes (P-256). Short-form lengths, plus the 0x81 long form for the
     * sequence, are handled.
     */
    private fun derToRawEcdsa(der: ByteArray): ByteArray {
        var pos = 0
        fun readByte(): Int = der[pos++].toInt() and 0xFF
        fun readLength(): Int {
            val first = readByte()
            if (first < 0x80) return first
            require(first == 0x81) { "unsupported DER length form: $first" }
            return readByte()
        }
        fun readInteger(): BigInteger {
            require(readByte() == 0x02) { "expected DER INTEGER" }
            val length = readLength()
            val value = der.copyOfRange(pos, pos + length)
            pos += length
            return BigInteger(1, value)
        }
        require(readByte() == 0x30) { "DER ECDSA signature must start with SEQUENCE" }
        readLength()
        val r = readInteger()
        val s = readInteger()
        return r.toFixedBytes(32) + s.toFixedBytes(32)
    }

    private fun BigInteger.toFixedBytes(size: Int): ByteArray {
        val raw = toByteArray()
        return when {
            raw.size == size -> raw
            raw.size > size -> raw.copyOfRange(raw.size - size, raw.size)
            else -> ByteArray(size - raw.size) + raw
        }
    }

    internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
