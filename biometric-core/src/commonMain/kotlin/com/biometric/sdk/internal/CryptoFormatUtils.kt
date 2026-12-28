package com.biometric.sdk.internal

/**
 * Cross-platform ECDSA P-256 (secp256r1) X.509 SPKI and ASN.1 DER signature format utilities.
 */
internal object CryptoFormatUtils {
    private const val UNCOMPRESSED_POINT_LENGTH = 65
    private const val UNCOMPRESSED_POINT_PREFIX: Byte = 0x04
    private const val P256_MAX_DER_INTEGER_BYTES = 33
    private const val ASN1_TAG_SEQUENCE: Int = 0x30
    private const val ASN1_TAG_INTEGER: Int = 0x02

    /**
     * Standard 26-byte ASN.1 X.509 SubjectPublicKeyInfo header for uncompressed EC P-256 (secp256r1):
     * 3059301306072a8648ce3d020106082a8648ce3d030107034200
     */
    val P256_SPKI_HEADER: ByteArray = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(),
        0x48, 0xce.toByte(), 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00
    )

    const val P256_SPKI_TOTAL_LENGTH: Int = 26 + UNCOMPRESSED_POINT_LENGTH // 91 bytes

    fun wrapP256PublicKeyToSpkiDer(rawUncompressedPoint: ByteArray): ByteArray {
        require(rawUncompressedPoint.size == UNCOMPRESSED_POINT_LENGTH) {
            "Expected $UNCOMPRESSED_POINT_LENGTH-byte uncompressed P-256 point, got ${rawUncompressedPoint.size} bytes."
        }
        require(rawUncompressedPoint[0] == UNCOMPRESSED_POINT_PREFIX) {
            "Expected uncompressed EC point prefix 0x04."
        }
        val spki = ByteArray(P256_SPKI_TOTAL_LENGTH)
        P256_SPKI_HEADER.copyInto(spki, destinationOffset = 0)
        rawUncompressedPoint.copyInto(spki, destinationOffset = P256_SPKI_HEADER.size)
        return spki
    }

    fun unwrapSpkiDerToP256Point(spkiDer: ByteArray): ByteArray {
        require(isValidP256SpkiDer(spkiDer)) {
            "Invalid X.509 P-256 SPKI DER public key."
        }
        return spkiDer.copyOfRange(P256_SPKI_HEADER.size, P256_SPKI_TOTAL_LENGTH)
    }

    fun isValidP256SpkiDer(spkiDer: ByteArray): Boolean {
        if (spkiDer.size != P256_SPKI_TOTAL_LENGTH) return false
        for (i in P256_SPKI_HEADER.indices) {
            if (spkiDer[i] != P256_SPKI_HEADER[i]) return false
        }
        return spkiDer[P256_SPKI_HEADER.size] == UNCOMPRESSED_POINT_PREFIX
    }

    /**
     * Validates a canonical ASN.1 DER ECDSA signature: SEQUENCE { INTEGER r, INTEGER s }
     * with positive, non-zero, minimal-length big-endian integers for curve P-256.
     */
    fun isValidEcdsaDerSignature(signatureDer: ByteArray): Boolean {
        if (signatureDer.size < 8 || signatureDer.size > 72) return false
        if ((signatureDer[0].toInt() and 0xFF) != ASN1_TAG_SEQUENCE) return false

        val seqLength = signatureDer[1].toInt() and 0xFF
        // Short-form DER length required since P-256 ECDSA DER signatures never exceed 72 bytes.
        if (seqLength >= 0x80 || seqLength + 2 != signatureDer.size) return false

        val afterR = validatePositiveDerInteger(signatureDer, offset = 2) ?: return false
        val afterS = validatePositiveDerInteger(signatureDer, offset = afterR) ?: return false
        return afterS == signatureDer.size
    }

    private fun validatePositiveDerInteger(bytes: ByteArray, offset: Int): Int? {
        if (offset + 2 >= bytes.size) return null
        if ((bytes[offset].toInt() and 0xFF) != ASN1_TAG_INTEGER) return null

        val intLen = bytes[offset + 1].toInt() and 0xFF
        if (intLen < 1 || intLen > P256_MAX_DER_INTEGER_BYTES) return null

        val valueStart = offset + 2
        val valueEnd = valueStart + intLen
        if (valueEnd > bytes.size) return null

        val firstByte = bytes[valueStart].toInt() and 0xFF
        // DER positive integer must not have MSB set.
        if ((firstByte and 0x80) != 0) return null

        if (intLen == 1) {
            if (firstByte == 0x00) return null // r/s must be strictly positive (> 0).
            return valueEnd
        }

        // Leading 0x00 is legal ONLY when the next byte has MSB set (to keep integer positive).
        if (firstByte == 0x00) {
            val secondByte = bytes[valueStart + 1].toInt() and 0xFF
            if ((secondByte and 0x80) == 0) return null
        } else if (intLen == P256_MAX_DER_INTEGER_BYTES) {
            // 33-byte magnitude without leading 0x00 exceeds 256-bit P-256 order.
            return null
        }

        return valueEnd
    }
}
