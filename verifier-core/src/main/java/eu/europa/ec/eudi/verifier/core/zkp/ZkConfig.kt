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

import org.multipaz.mdoc.zkp.ZkSystemRepository
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * Configuration for zero-knowledge (ZK) proof verification of device responses.
 *
 * @property zkSystemRepository The repository of ZK systems used to advertise and verify proofs.
 * @property freshnessTolerance The maximum accepted age of a ZK proof's timestamp. Must be positive.
 */
data class ZkConfig(
    val zkSystemRepository: ZkSystemRepository,
    val freshnessTolerance: Duration = DEFAULT_FRESHNESS_TOLERANCE,
) {
    init {
        require(freshnessTolerance.isPositive()) { "freshnessTolerance must be positive" }
    }

    companion object {
        /** Default freshness tolerance for ZK proofs: 5 minutes. */
        val DEFAULT_FRESHNESS_TOLERANCE: Duration = 5.minutes
    }
}
