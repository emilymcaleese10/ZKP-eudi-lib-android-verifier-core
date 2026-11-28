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
package eu.europa.ec.eudi.verifier.core.response

import eu.europa.ec.eudi.verifier.core.DataElementIdentifier
import eu.europa.ec.eudi.verifier.core.DocType
import eu.europa.ec.eudi.verifier.core.Namespace
import org.multipaz.trustmanagement.TrustResult
import kotlin.time.Instant

/**
 * How the verifier obtained the claims for a document type.
 */
enum class PresentationRoute {
    /** Claims were obtained from a verified zero-knowledge proof. */
    ZK_PROOF,

    /** Claims were obtained from the full mdoc document in the device response. */
    FULL_DOCUMENT,

    /** No claims are available for the document type. */
    NONE
}

/**
 * The outcome of verifying a zero-knowledge proof for one document.
 *
 * @property docType The document type the proof was verified for.
 * @property zkSystemSpecId The identifier of the ZK system spec used to produce the proof.
 * @property timestamp The timestamp associated with the proof.
 * @property proofValid Whether the ZK proof verified cryptographically.
 * @property proofError The reason the proof failed, or null when [proofValid] is true.
 * @property issuerTrusted Whether the issuer certificate chain was trusted.
 * @property trustResult The trust evaluation result, or null when there is no trust manager or no msoX5chain.
 * @property fresh Whether the proof timestamp is within the configured freshness tolerance.
 * @property claims The disclosed issuer-signed values, grouped by namespace and element identifier.
 */
data class ZkVerificationResult(
    val docType: DocType,
    val zkSystemSpecId: String,
    val timestamp: Instant,
    val proofValid: Boolean,
    val proofError: String?,
    val issuerTrusted: Boolean,
    val trustResult: TrustResult?,
    val fresh: Boolean,
    val claims: Map<Namespace, Map<DataElementIdentifier, Any?>>,
) {
    /** True when the proof is valid, the issuer is trusted and the proof is fresh. */
    val isValid: Boolean
        get() = proofValid && issuerTrusted && fresh
}
