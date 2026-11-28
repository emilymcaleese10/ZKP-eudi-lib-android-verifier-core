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
package eu.europa.ec.eudi.verifier.core.zkp

import eu.europa.ec.eudi.verifier.core.parse.CborParserUtil
import eu.europa.ec.eudi.verifier.core.response.ZkVerificationResult
import kotlin.time.Clock
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.trustmanagement.TrustResult

/**
 * Verifies a single zero-knowledge (ZK) document of a device response.
 *
 * Every check runs even when an earlier one fails, so the returned [ZkVerificationResult]
 * reports the proof, trust and freshness outcomes independently. Bad proofs are reported
 * in the result and never thrown.
 *
 * @property zkConfig The ZK configuration providing the ZK system repository and freshness tolerance.
 * @property trustManager The trust manager used to check the issuer certificate chain, or null
 * when no trust evaluation is configured.
 * @property clock The clock used for the freshness check.
 */
internal class ZkProofVerifier(
    private val zkConfig: ZkConfig,
    private val trustManager: TrustManagerInterface?,
    private val clock: Clock = Clock.System,
) {

    /**
     * Verifies [zkDocument] against [sessionTranscript].
     *
     * @return The verification result. Never throws for a bad proof.
     */
    suspend fun verify(zkDocument: ZkDocument, sessionTranscript: DataItem): ZkVerificationResult {
        val data = zkDocument.documentData
        val now = clock.now()

        // 1. Proof
        val spec = zkConfig.zkSystemRepository.getAllZkSystemSpecs().find { it.id == data.zkSystemSpecId }
        val system = spec?.let { zkConfig.zkSystemRepository.lookup(it.system) }
        val proofValid: Boolean
        val proofError: String?
        if (spec == null || system == null) {
            proofValid = false
            proofError = "Unknown ZK system spec: ${data.zkSystemSpecId}"
        } else {
            val failure: Exception? = try {
                system.verifyProof(zkDocument, spec, sessionTranscript)
                null
            } catch (e: Exception) {
                e
            }
            proofValid = failure == null
            proofError = failure?.let { it.message ?: it::class.simpleName ?: it.toString() }
        }

        // 2. Trust
        val chain = data.msoX5chain
        val trustResult: TrustResult? = if (trustManager == null || chain == null || chain.certificates.isEmpty()) {
            null
        } else {
            try {
                trustManager.verify(chain.certificates, now)
            } catch (e: Exception) {
                TrustResult(isTrusted = false, error = e)
            }
        }
        val issuerTrusted = trustResult?.isTrusted == true

        // 3. Freshness
        val fresh = (now - data.timestamp).absoluteValue <= zkConfig.freshnessTolerance

        // 4. Claims
        val claims = data.issuerSigned.mapValues { (_, elements) ->
            elements.mapValues { (_, item) -> CborParserUtil.parse(Cbor.encode(item)) }
        }

        return ZkVerificationResult(
            docType = data.docType,
            zkSystemSpecId = data.zkSystemSpecId,
            timestamp = data.timestamp,
            proofValid = proofValid,
            proofError = proofError,
            issuerTrusted = issuerTrusted,
            trustResult = trustResult,
            fresh = fresh,
            claims = claims,
        )
    }
}
