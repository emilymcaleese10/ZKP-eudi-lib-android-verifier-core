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

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.util.Base64
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import java.io.ByteArrayOutputStream
import java.security.interfaces.ECPrivateKey
import java.time.Instant
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.zip.DeflaterOutputStream

/**
 * Token Status List (draft-ietf-oauth-status-list) fixtures: signed `statuslist+jwt` tokens and
 * an in-memory HTTP client that serves them. Built with Nimbus and Ktor (no Multipaz).
 */
object StatusListFixtures {

    /**
     * A CA and status-list signer valid until 2099. The tests check tokens against the real
     * clock (statium and the trust manager use "now"), so a short validity would make them fail
     * after a fixed date.
     */
    fun createStatusIssuer(): TestPki.IssuerPki {
        val ca = TestPki.createCa(
            commonName = "Status List Test CA",
            notBefore = Instant.parse("2024-01-01T00:00:00Z"),
            notAfter = Instant.parse("2099-01-01T00:00:00Z"),
        )
        val signer = TestPki.createDocumentSigner(
            ca,
            commonName = "Status List Test Signer",
            notBefore = Instant.parse("2024-01-01T00:00:00Z"),
            notAfter = Instant.parse("2099-01-01T00:00:00Z"),
        )
        return TestPki.IssuerPki(ca, signer)
    }

    /** Packs 1-bit statuses (index i → byte i/8, bit i%8, least significant bit first). */
    fun packOneBitStatuses(size: Int, invalidIndices: Set<Int>): ByteArray {
        val bytes = ByteArray((size + 7) / 8)
        invalidIndices.forEach { i -> bytes[i / 8] = (bytes[i / 8].toInt() or (1 shl (i % 8))).toByte() }
        return bytes
    }

    fun statusListJwt(
        uri: String,
        statuses: ByteArray,
        signer: TestPki.Credential,
        issuedAt: Instant = Instant.now().minusSeconds(60),
        expiresAt: Instant? = Instant.now().plusSeconds(3600),
        includeX5c: Boolean = true,
        type: String = "statuslist+jwt",
    ): String {
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType(type))
            .apply { if (includeX5c) x509CertChain(listOf(Base64.encode(signer.certificate.encoded))) }
            .build()
        val claims = JWTClaimsSet.Builder()
            .subject(uri)
            .issueTime(Date.from(issuedAt))
            .apply { expiresAt?.let { expirationTime(Date.from(it)) } }
            .claim("status_list", mapOf("bits" to 1, "lst" to base64UrlNoPadding(zlib(statuses))))
            .build()
        return SignedJWT(header, claims).apply { sign(ECDSASigner(signer.keyPair.private as ECPrivateKey)) }.serialize()
    }

    /** Ktor client whose requests are answered from [tokens] (uri → JWT); unknown URIs get 404. */
    class StatusListServer(private val tokens: Map<String, String>, private val failWith: HttpStatusCode? = null) {
        val requestedUrls: MutableList<String> = CopyOnWriteArrayList()

        val client = HttpClient(MockEngine { request ->
            val url = request.url.toString().substringBefore('?')
            requestedUrls += request.url.toString()
            val token = tokens[url]
            when {
                failWith != null -> respond("server error", failWith)
                token == null -> respond("not found", HttpStatusCode.NotFound)
                else -> respond(
                    content = token,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/statuslist+jwt"),
                )
            }
        })
    }

    private fun zlib(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().also { out -> DeflaterOutputStream(out).use { it.write(bytes) } }.toByteArray()

    private fun base64UrlNoPadding(bytes: ByteArray): String =
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
