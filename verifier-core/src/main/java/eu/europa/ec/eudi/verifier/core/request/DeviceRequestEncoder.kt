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

import eu.europa.ec.eudi.verifier.core.zkp.ZkConfig
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Algorithm
import org.multipaz.mdoc.request.DeviceRequestGenerator
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DeviceRequest as MultipazDeviceRequest
import org.multipaz.mdoc.request.ZkRequest

/**
 * Encodes a [DeviceRequest] into the `DeviceRequest` CBOR bytes sent to the wallet.
 *
 * Two paths, chosen by whether any [DocRequest] carries a [ZkProofRequest]:
 *
 * - **Non-ZK requests** (no document has `zkProof`): the bytes are produced exactly as before ZK support,
 *   with the deprecated [DeviceRequestGenerator] and no `requestInfo`. This keeps existing verifiers and
 *   tests unaffected, and keeps the encoding byte-identical.
 * - **ZK requests** (at least one document has `zkProof`): the request is built with
 *   [MultipazDeviceRequest.Builder] and a [DocRequestInfo] carrying a [ZkRequest] for each such document.
 *   This path is needed because the deprecated [DeviceRequestGenerator] writes a `zkRequest` that the
 *   wallet rejects (it has no `zkSystemId` and no `zkRequired`).
 */
internal object DeviceRequestEncoder {

    /**
     * Encodes [request] for the session identified by [sessionTranscript].
     *
     * @param zkConfig the ZK configuration, required when some document asks for a ZK proof.
     * @return the encoded DeviceRequest bytes.
     * @throws IllegalStateException if some document has a `zkProof` and [zkConfig] is null,
     * or if the ZK system repository advertises no specs.
     */
    suspend fun encode(request: DeviceRequest, sessionTranscript: ByteArray, zkConfig: ZkConfig?): ByteArray {
        if (request.docRequests.none { it.zkProof != null }) {
            return encodeWithoutZk(request, sessionTranscript)
        }

        checkNotNull(zkConfig) { "ZK proof requested but ZK is not configured (TransferConfig.configureZkp)" }
        val specs = zkConfig.zkSystemRepository.getAllZkSystemSpecs()
        check(specs.isNotEmpty()) { "No ZK system specs available" }

        val builder = MultipazDeviceRequest.Builder(sessionTranscript = Cbor.decode(sessionTranscript))
        request.docRequests.forEach { doc ->
            builder.addDocRequest(
                docType = doc.docType,
                nameSpaces = doc.itemsRequest,
                docRequestInfo = doc.zkProof?.let {
                    DocRequestInfo(zkRequest = ZkRequest(systemSpecs = specs, zkRequired = it.required))
                },
            )
        }
        return Cbor.encode(builder.build().toDataItem())
    }

    /** Pre-ZK encoding, kept byte-for-byte identical to the previous `TransferManagerImpl.sendRequest`. */
    private fun encodeWithoutZk(request: DeviceRequest, sessionTranscript: ByteArray): ByteArray {
        // Multipaz 0.101: addDocumentRequest is a suspend function (runBlocking keeps the
        // previous synchronous behaviour).
        val requestGenerator = DeviceRequestGenerator(sessionTranscript).apply {
            runBlocking {
                request.docRequests.forEach { doc ->
                    addDocumentRequest(
                        docType = doc.docType,
                        itemsToRequest = doc.itemsRequest,
                        readerKeyCertificateChain = null,
                        requestInfo = null,
                        readerKey = null,
                        signatureAlgorithm = Algorithm.UNSET,
                    )
                }
            }
        }
        return requestGenerator.generate()
    }
}
