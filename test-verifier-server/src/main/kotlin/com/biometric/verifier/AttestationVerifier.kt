package com.biometric.verifier

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

internal data class AttestationCheckResult(
    val accepted: Boolean,
    val status: AttestationStatus,
    val summary: String,
    val reason: String? = null
)

/**
 * Offline verifier for Android Key Attestation X.509 chains (OID 1.3.6.1.4.1.11129.2.1.17),
 * iOS App Attest CBOR payloads, and explicit unattested simulator/policy payloads.
 */
internal object AttestationVerifier {
    private const val ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    fun verify(
        platform: String,
        attestation: AttestationDto,
        expectedPublicKeySpkiDer: ByteArray,
        expectedChallenge: ByteArray
    ): AttestationCheckResult {
        return when (attestation.type) {
            AttestationType.NONE -> {
                val reason = attestation.reason?.trim().orEmpty()
                if (reason.isEmpty()) {
                    AttestationCheckResult(
                        accepted = false,
                        status = AttestationStatus.REJECTED,
                        summary = "Rejected empty AttestationPayload.None reason",
                        reason = "Attestation NONE requires a non-blank reason"
                    )
                } else {
                    AttestationCheckResult(
                        accepted = true,
                        status = AttestationStatus.UNATTESTED,
                        summary = "unattested: $reason"
                    )
                }
            }

            AttestationType.ANDROID_KEY_ATTESTATION -> {
                if (!platform.equals("ANDROID", ignoreCase = true)) {
                    return AttestationCheckResult(
                        accepted = false,
                        status = AttestationStatus.REJECTED,
                        summary = "Platform mismatch for Android attestation",
                        reason = "Expected ANDROID platform for ANDROID_KEY_ATTESTATION"
                    )
                }
                verifyAndroidChain(
                    chainBase64 = attestation.certificateChainDerBase64.orEmpty(),
                    expectedPublicKeySpkiDer = expectedPublicKeySpkiDer,
                    expectedChallenge = expectedChallenge
                )
            }

            AttestationType.IOS_APP_ATTEST -> {
                if (!platform.equals("IOS", ignoreCase = true)) {
                    return AttestationCheckResult(
                        accepted = false,
                        status = AttestationStatus.REJECTED,
                        summary = "Platform mismatch for iOS attestation",
                        reason = "Expected IOS platform for IOS_APP_ATTEST"
                    )
                }
                verifyIosAppAttest(
                    keyId = attestation.keyId.orEmpty(),
                    cborBase64 = attestation.attestationObjectCborBase64.orEmpty()
                )
            }
        }
    }

    private fun verifyAndroidChain(
        chainBase64: List<String>,
        expectedPublicKeySpkiDer: ByteArray,
        expectedChallenge: ByteArray
    ): AttestationCheckResult {
        if (chainBase64.isEmpty()) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Missing Android certificate chain",
                reason = "certificateChainDerBase64 must not be empty"
            )
        }

        val certFactory = CertificateFactory.getInstance("X.509")
        val certs = try {
            chainBase64.map { b64 ->
                val der = decodeBase64Flexible(b64)
                certFactory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            }
        } catch (e: Exception) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Malformed X.509 certificate in chain",
                reason = "Invalid X.509 DER certificate: ${e.message}"
            )
        }

        // Leaf public key must match enrolled SPKI DER public key.
        val leaf = certs.first()
        if (!leaf.publicKey.encoded.contentEquals(expectedPublicKeySpkiDer)) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Leaf certificate public key mismatch",
                reason = "Leaf X.509 public key does not match publicKeySpkiDer"
            )
        }

        // Verify cryptographic signatures along the certificate chain.
        try {
            for (i in 0 until certs.size - 1) {
                certs[i].verify(certs[i + 1].publicKey)
            }
            if (certs.size == 1 || certs.last().issuerX500Principal == certs.last().subjectX500Principal) {
                certs.last().verify(certs.last().publicKey)
            }
        } catch (e: Exception) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Certificate chain signature failure",
                reason = "X.509 chain signature verification failed: ${e.message}"
            )
        }

        // Parse Android Key Attestation extension (1.3.6.1.4.1.11129.2.1.17) and check challenge.
        val extValue = leaf.getExtensionValue(ANDROID_KEY_ATTESTATION_OID)
            ?: return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Missing Android key attestation extension",
                reason = "Leaf certificate missing OID $ANDROID_KEY_ATTESTATION_OID"
            )

        val embeddedChallenge = extractAndroidAttestationChallenge(extValue)
            ?: return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Malformed Android attestation extension",
                reason = "Failed to decode attestationChallenge from OID $ANDROID_KEY_ATTESTATION_OID"
            )

        if (!embeddedChallenge.contentEquals(expectedChallenge)) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Android attestation challenge mismatch",
                reason = "Embedded attestationChallenge does not match issued challenge"
            )
        }

        val rootSubject = certs.last().subjectX500Principal.name
        val isGoogleRootHint = rootSubject.contains("Google", ignoreCase = true)
        val status = if (isGoogleRootHint && certs.size >= 2) {
            AttestationStatus.VERIFIED_CHAIN
        } else {
            AttestationStatus.DEV_OR_UNPINNED_ROOT
        }

        return AttestationCheckResult(
            accepted = true,
            status = status,
            summary = "Android X.509 chain verified offline (certs=${certs.size}, rootTrust=${status.name})"
        )
    }

    private fun verifyIosAppAttest(keyId: String, cborBase64: String): AttestationCheckResult {
        if (keyId.isBlank() || cborBase64.isBlank()) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Missing iOS App Attest fields",
                reason = "keyId and attestationObjectCborBase64 must be non-blank"
            )
        }
        val cborBytes = try {
            decodeBase64Flexible(cborBase64)
        } catch (e: Exception) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Invalid Base64 in iOS attestation",
                reason = "Invalid Base64 CBOR payload: ${e.message}"
            )
        }

        val root = try {
            CborDecoder(cborBytes).decodeNext()
        } catch (e: Exception) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Malformed iOS CBOR payload",
                reason = "CBOR parse error: ${e.message}"
            )
        }

        @Suppress("UNCHECKED_CAST")
        val map = root as? Map<Any?, Any?> ?: return AttestationCheckResult(
            accepted = false,
            status = AttestationStatus.REJECTED,
            summary = "iOS attestation CBOR root is not a map",
            reason = "Expected CBOR map for App Attest attestationObject"
        )

        val fmt = map["fmt"] as? String
        val authData = map["authData"] as? ByteArray
        val attStmt = map["attStmt"] as? Map<*, *>
        if (fmt.isNullOrBlank() || authData == null || authData.size < 37 || attStmt == null) {
            return AttestationCheckResult(
                accepted = false,
                status = AttestationStatus.REJECTED,
                summary = "Incomplete iOS App Attest CBOR fields",
                reason = "Missing fmt, attStmt, or >=37-byte authData in CBOR attestationObject"
            )
        }

        // If x5c certificates are present, verify DER X.509 parsing & chain signatures offline.
        val x5c = attStmt["x5c"] as? List<*>
        var certCount = 0
        if (!x5c.isNullOrEmpty()) {
            val certFactory = CertificateFactory.getInstance("X.509")
            val certs = try {
                x5c.map { entry ->
                    val der = entry as? ByteArray
                        ?: error("x5c entry is not a CBOR byte string")
                    certFactory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
                }
            } catch (e: Exception) {
                return AttestationCheckResult(
                    accepted = false,
                    status = AttestationStatus.REJECTED,
                    summary = "Malformed x5c certificate in iOS App Attest",
                    reason = "Invalid x5c certificate: ${e.message}"
                )
            }
            try {
                for (i in 0 until certs.size - 1) {
                    certs[i].verify(certs[i + 1].publicKey)
                }
            } catch (e: Exception) {
                return AttestationCheckResult(
                    accepted = false,
                    status = AttestationStatus.REJECTED,
                    summary = "iOS x5c chain signature failure",
                    reason = "x5c signature check failed: ${e.message}"
                )
            }
            certCount = certs.size
        }

        return AttestationCheckResult(
            accepted = true,
            status = AttestationStatus.PARSED_IOS_CBOR,
            summary = "iOS App Attest CBOR parsed offline (fmt=$fmt, authDataBytes=${authData.size}, x5cCerts=$certCount)"
        )
    }

    internal fun extractAndroidAttestationChallenge(extensionValue: ByteArray): ByteArray? {
        return try {
            // Certificate.getExtensionValue returns DER OCTET STRING wrapping KeyDescription SEQUENCE.
            val outerOctet = DerReader(extensionValue).readElement(expectedTag = 0x04)
            val seqReader = DerReader(DerReader(outerOctet).readElement(expectedTag = 0x30))
            seqReader.readElement(expectedTag = 0x02) // attestationVersion
            seqReader.readElement(expectedTag = 0x0A) // attestationSecurityLevel (ENUMERATED)
            seqReader.readElement(expectedTag = 0x02) // keymasterVersion
            seqReader.readElement(expectedTag = 0x0A) // keymasterSecurityLevel (ENUMERATED)
            seqReader.readElement(expectedTag = 0x04) // attestationChallenge (OCTET STRING)
        } catch (_: Exception) {
            null
        }
    }

    internal fun decodeBase64Flexible(input: String): ByteArray {
        val cleaned = input.trim()
        return if (cleaned.contains('-') || cleaned.contains('_')) {
            Base64.getUrlDecoder().decode(cleaned)
        } else {
            Base64.getDecoder().decode(cleaned)
        }
    }
}

private class DerReader(private val bytes: ByteArray) {
    private var offset = 0

    fun readElement(expectedTag: Int): ByteArray {
        require(offset < bytes.size) { "Unexpected EOF in DER" }
        val tag = bytes[offset++].toInt() and 0xFF
        require(tag == expectedTag) { "Expected DER tag 0x${expectedTag.toString(16)}, got 0x${tag.toString(16)}" }
        val length = readLength()
        require(offset + length <= bytes.size) { "DER length exceeds buffer" }
        val value = bytes.copyOfRange(offset, offset + length)
        offset += length
        return value
    }

    private fun readLength(): Int {
        require(offset < bytes.size) { "Missing DER length" }
        val first = bytes[offset++].toInt() and 0xFF
        if ((first and 0x80) == 0) return first
        val numBytes = first and 0x7F
        require(numBytes in 1..4 && offset + numBytes <= bytes.size) { "Invalid DER length header" }
        var len = 0
        repeat(numBytes) {
            len = (len shl 8) or (bytes[offset++].toInt() and 0xFF)
        }
        return len
    }
}

private class CborDecoder(private val bytes: ByteArray) {
    private var offset = 0

    fun decodeNext(): Any? {
        require(offset < bytes.size) { "Unexpected EOF in CBOR" }
        val initial = bytes[offset++].toInt() and 0xFF
        val majorType = initial ushr 5
        val additional = initial and 0x1F
        val lengthOrValue = readArgument(additional)

        return when (majorType) {
            0 -> lengthOrValue
            1 -> -1L - lengthOrValue
            2 -> readBytes(lengthOrValue.toInt())
            3 -> readBytes(lengthOrValue.toInt()).decodeToString()
            4 -> List(lengthOrValue.toInt()) { decodeNext() }
            5 -> buildMap<Any?, Any?> {
                repeat(lengthOrValue.toInt()) {
                    val k = decodeNext()
                    val v = decodeNext()
                    put(k, v)
                }
            }
            7 -> when (additional) {
                20 -> false
                21 -> true
                22 -> null
                else -> Unit
            }
            else -> error("Unsupported CBOR major type $majorType")
        }
    }

    private fun readArgument(additional: Int): Long = when {
        additional < 24 -> additional.toLong()
        additional == 24 -> (readBytes(1)[0].toInt() and 0xFF).toLong()
        additional == 25 -> {
            val b = readBytes(2)
            (((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)).toLong()
        }
        additional == 26 -> {
            val b = readBytes(4)
            (((b[0].toLong() and 0xFF) shl 24) or
                ((b[1].toLong() and 0xFF) shl 16) or
                ((b[2].toLong() and 0xFF) shl 8) or
                (b[3].toLong() and 0xFF))
        }
        else -> error("Unsupported CBOR additional info $additional")
    }

    private fun readBytes(count: Int): ByteArray {
        require(count >= 0 && offset + count <= bytes.size) { "CBOR length out of bounds" }
        val slice = bytes.copyOfRange(offset, offset + count)
        offset += count
        return slice
    }
}
