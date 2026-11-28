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

import android.content.Context
import kotlinx.io.bytestring.ByteString
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem

/**
 * Loads the Longfellow ZK circuits bundled in this library's assets and builds the
 * [ZkSystemRepository] used for ZK proof requests and verification.
 *
 * The circuit files are the wallet-core v7 Longfellow circuits (same file names, same bytes).
 * They must match the circuits shipped with the wallet: the circuit ids, circuit hashes and
 * attribute counts advertised in the request are derived from them, so a mismatch means the
 * wallet cannot produce proofs this verifier accepts.
 */
object LongfellowCircuits {

    /** Asset directory, relative to the library's assets, that holds [CIRCUIT_FILES]. */
    const val ASSET_DIR = "circuits/longfellow-libzk-v1"

    /** Names of the bundled v7 circuit files, each a path segment under [ASSET_DIR]. */
    val CIRCUIT_FILES: List<String> = listOf(
        "7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121",
        "7_2_4265_4096_6a5810683e62b6d7766ebd0d7ca72518a2b8325418142adcadb10d51dbbcd5ad",
        "7_3_4307_4096_8ee4849ae1293ae6fe5f9082ce3e5e15c4f198f2998c682fa1b727237d6d252f",
        "7_4_4415_4096_5aebdaaafe17296a3ef3ca6c80c6e7505e09291897c39700410a365fb278e460",
    )

    /**
     * Creates a new [LongfellowZkSystem] with all [CIRCUIT_FILES] added, wrapped in a
     * [ZkSystemRepository]. Reads every circuit from the assets synchronously, so call it off the
     * main thread when possible.
     */
    @JvmStatic
    fun zkSystemRepository(context: Context): ZkSystemRepository {
        val system = LongfellowZkSystem()
        CIRCUIT_FILES.forEach { name ->
            val bytes = context.applicationContext.assets.open("$ASSET_DIR/$name").use { it.readBytes() }
            system.addCircuit(circuitFilename = name, circuitBytes = ByteString(bytes))
        }
        return ZkSystemRepository().add(system)
    }
}
