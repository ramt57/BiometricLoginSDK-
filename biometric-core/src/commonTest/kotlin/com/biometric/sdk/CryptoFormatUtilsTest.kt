package com.biometric.sdk

import com.biometric.sdk.internal.CryptoFormatUtils
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class CryptoFormatUtilsTest {

    @Test
    fun `wrap and unwrap P-256 public key preserves 91-byte SPKI DER format`() {
        val rawPoint = ByteArray(65) { idx ->
            if (idx == 0) 0x04 else (idx and 0xFF).toByte()
        }

        val spki = CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(rawPoint)
        assertEquals(91, spki.size)
        assertTrue(CryptoFormatUtils.isValidP256SpkiDer(spki))

        val unwrapped = CryptoFormatUtils.unwrapSpkiDerToP256Point(spki)
        assertContentEquals(rawPoint, unwrapped)
    }

    @Test
    fun `wrap rejects invalid point length or missing 0x04 prefix`() {
        assertFailsWith<IllegalArgumentException> {
            CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(ByteArray(64) { 0x04 })
        }
        assertFailsWith<IllegalArgumentException> {
            CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(ByteArray(65) { 0x02 })
        }
    }

    @Test
    fun `isValidP256SpkiDer and unwrap reject corrupted headers or lengths`() {
        val rawPoint = ByteArray(65) { idx -> if (idx == 0) 0x04 else 0x11 }
        val valid = CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(rawPoint)

        val badHeader = valid.copyOf().apply { this[0] = 0x31 }
        assertFalse(CryptoFormatUtils.isValidP256SpkiDer(badHeader))
        assertFailsWith<IllegalArgumentException> {
            CryptoFormatUtils.unwrapSpkiDerToP256Point(badHeader)
        }

        val badPrefix = valid.copyOf().apply { this[26] = 0x02 }
        assertFalse(CryptoFormatUtils.isValidP256SpkiDer(badPrefix))
        assertFalse(CryptoFormatUtils.isValidP256SpkiDer(ByteArray(90)))
    }

    @Test
    fun `isValidEcdsaDerSignature accepts minimal canonical DER with and without high-bit padding`() {
        // r = 33 bytes (0x00 + 0x80..), s = 32 bytes (0x7F..)
        val r = byteArrayOf(0x00, 0x80.toByte()) + ByteArray(31) { 0x01 }
        val s = byteArrayOf(0x7F) + ByteArray(31) { 0x02 }
        val sig = derSignature(r, s)

        assertTrue(CryptoFormatUtils.isValidEcdsaDerSignature(sig))
    }

    @Test
    fun `isValidEcdsaDerSignature rejects malformed, non-minimal, negative, zero, and trailing-byte inputs`() {
        val validR = ByteArray(32) { 0x11 }
        val validS = ByteArray(32) { 0x22 }
        val validSig = derSignature(validR, validS)
        assertTrue(CryptoFormatUtils.isValidEcdsaDerSignature(validSig))

        // Trailing byte
        assertFalse(CryptoFormatUtils.isValidEcdsaDerSignature(validSig + byteArrayOf(0x00)))
        // Wrong outer tag
        assertFalse(CryptoFormatUtils.isValidEcdsaDerSignature(validSig.copyOf().apply { this[0] = 0x31 }))
        // Negative r (high bit set without leading 0x00)
        assertFalse(
            CryptoFormatUtils.isValidEcdsaDerSignature(
                derSignature(byteArrayOf(0x80.toByte(), 0x01), validS)
            )
        )
        // Non-minimal leading 0x00 (next byte MSB is 0)
        assertFalse(
            CryptoFormatUtils.isValidEcdsaDerSignature(
                derSignature(byteArrayOf(0x00, 0x7F, 0x01), validS)
            )
        )
        // Zero integer
        assertFalse(CryptoFormatUtils.isValidEcdsaDerSignature(derSignature(byteArrayOf(0x00), validS)))
        // Oversized 33-byte non-zero-prefixed integer
        assertFalse(
            CryptoFormatUtils.isValidEcdsaDerSignature(
                derSignature(ByteArray(33) { 0x01 }, validS)
            )
        )
        // Too short
        assertFalse(CryptoFormatUtils.isValidEcdsaDerSignature(ByteArray(7)))
    }

    @Test
    fun `EnrollmentArtifact and AttestationPayload redact secrets in toString and compare by content`() {
        val pub1 = CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(ByteArray(65) { idx -> if (idx == 0) 0x04 else 0x55 })
        val cert1 = byteArrayOf(0x01, 0x02, 0x03)
        val a1 = EnrollmentArtifact(
            alias = "k1",
            publicKeySpkiDer = pub1,
            algorithm = KeyAlgorithm.ECDSA_P256_SHA256,
            securityLevel = HardwareSecurityLevel.STRONGBOX,
            attestation = AttestationPayload.AndroidKeyAttestation(listOf(cert1))
        )
        val a2 = EnrollmentArtifact(
            alias = "k1",
            publicKeySpkiDer = pub1.copyOf(),
            algorithm = KeyAlgorithm.ECDSA_P256_SHA256,
            securityLevel = HardwareSecurityLevel.STRONGBOX,
            attestation = AttestationPayload.AndroidKeyAttestation(listOf(cert1.copyOf()))
        )

        assertEquals(a1, a2)
        assertEquals(a1.hashCode(), a2.hashCode())
        assertTrue(a1.toString().contains("[REDACTED 91 bytes]"))
        assertTrue(a1.toString().contains("[REDACTED 1 certificates]"))
        assertFalse(a1.toString().contains("55"))

        val ios1 = AttestationPayload.IosAppAttest("secret-key-id", byteArrayOf(9, 8, 7))
        val ios2 = AttestationPayload.IosAppAttest("secret-key-id", byteArrayOf(9, 8, 7))
        assertEquals(ios1, ios2)
        assertEquals(ios1.hashCode(), ios2.hashCode())
        assertFalse(ios1.toString().contains("secret-key-id"))
        assertTrue(ios1.toString().contains("[REDACTED 3 bytes]"))

        val sig1 = SignedChallenge("k1", byteArrayOf(1, 2, 3, 4), KeyAlgorithm.ECDSA_P256_SHA256)
        val sig2 = SignedChallenge("k1", byteArrayOf(1, 2, 3, 4), KeyAlgorithm.ECDSA_P256_SHA256)
        val sig3 = SignedChallenge("k2", byteArrayOf(1, 2, 3, 4), KeyAlgorithm.ECDSA_P256_SHA256)
        assertEquals(sig1, sig2)
        assertEquals(sig1.hashCode(), sig2.hashCode())
        assertNotEquals(sig1, sig3)
        assertTrue(sig1.toString().contains("[REDACTED 4 bytes]"))
    }

    private fun derSignature(r: ByteArray, s: ByteArray): ByteArray {
        val rPart = byteArrayOf(0x02, r.size.toByte()) + r
        val sPart = byteArrayOf(0x02, s.size.toByte()) + s
        val seqBody = rPart + sPart
        return byteArrayOf(0x30, seqBody.size.toByte()) + seqBody
    }
}
