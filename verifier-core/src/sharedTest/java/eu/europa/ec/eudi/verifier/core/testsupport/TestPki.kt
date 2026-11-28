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

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicLong

/**
 * Minimal test PKI for mdoc issuance, built only from the JDK and BouncyCastle (no Multipaz APIs),
 * so the same certificates are produced before and after a Multipaz upgrade.
 *
 * The certificates satisfy what the Multipaz trust manager checks when it builds a chain:
 * - CA: self-signed, BasicConstraints CA=true, KeyUsage keyCertSign, SubjectKeyIdentifier.
 * - Document signer (DS): issued by the CA, KeyUsage digitalSignature,
 *   AuthorityKeyIdentifier = CA's SubjectKeyIdentifier.
 */
object TestPki {

    /** Fixed instants so trust checks are deterministic. Tests verify at [TRUST_CHECK_TIME]. */
    val CA_NOT_BEFORE: Instant = Instant.parse("2024-01-01T00:00:00Z")
    val CA_NOT_AFTER: Instant = Instant.parse("2040-01-01T00:00:00Z")
    val DS_NOT_BEFORE: Instant = Instant.parse("2025-01-01T00:00:00Z")
    val DS_NOT_AFTER: Instant = Instant.parse("2030-01-01T00:00:00Z")
    val TRUST_CHECK_TIME: Instant = Instant.parse("2026-06-01T12:00:00Z")

    private val serials = AtomicLong(1000)

    data class Credential(val certificate: X509Certificate, val keyPair: KeyPair)

    /** A CA plus a document signer it issued. */
    data class IssuerPki(val ca: Credential, val documentSigner: Credential)

    fun newEcKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    fun createCa(
        commonName: String = "Test IACA",
        organization: String = "EUDI Verifier Tests",
        country: String = "UT",
        notBefore: Instant = CA_NOT_BEFORE,
        notAfter: Instant = CA_NOT_AFTER,
    ): Credential {
        val keyPair = newEcKeyPair()
        val name = X500Name("CN=$commonName, O=$organization, C=$country")
        val ext = JcaX509ExtensionUtils()
        val builder = JcaX509v3CertificateBuilder(
            name,
            BigInteger.valueOf(serials.incrementAndGet()),
            Date.from(notBefore),
            Date.from(notAfter),
            name,
            keyPair.public
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            .addExtension(
                Extension.keyUsage, true,
                KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
            )
            .addExtension(
                Extension.subjectKeyIdentifier, false,
                ext.createSubjectKeyIdentifier(keyPair.public)
            )
        return Credential(sign(builder, keyPair), keyPair)
    }

    fun createDocumentSigner(
        ca: Credential,
        commonName: String = "Test Document Signer",
        organization: String = "EUDI Verifier Tests",
        country: String = "UT",
        notBefore: Instant = DS_NOT_BEFORE,
        notAfter: Instant = DS_NOT_AFTER,
    ): Credential {
        val keyPair = newEcKeyPair()
        val ext = JcaX509ExtensionUtils()
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(ca.certificate.subjectX500Principal.encoded),
            BigInteger.valueOf(serials.incrementAndGet()),
            Date.from(notBefore),
            Date.from(notAfter),
            X500Name("CN=$commonName, O=$organization, C=$country"),
            keyPair.public
        )
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            .addExtension(
                Extension.subjectKeyIdentifier, false,
                ext.createSubjectKeyIdentifier(keyPair.public)
            )
            .addExtension(
                Extension.authorityKeyIdentifier, false,
                ext.createAuthorityKeyIdentifier(ca.certificate)
            )
        return Credential(sign(builder, ca.keyPair), keyPair)
    }

    fun createIssuer(
        caCommonName: String = "Test IACA",
        dsCommonName: String = "Test Document Signer",
    ): IssuerPki {
        val ca = createCa(commonName = caCommonName)
        return IssuerPki(ca, createDocumentSigner(ca, commonName = dsCommonName))
    }

    private fun sign(builder: X509v3CertificateBuilder, signer: KeyPair): X509Certificate {
        val contentSigner = JcaContentSignerBuilder("SHA256withECDSA").build(signer.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(contentSigner))
    }
}
