package com.biometric.verifier

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class VerifierEnrollTest {

    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun `GET challenge returns 32-byte Base64URL nonce with 60s TTL and rejects blank userId`() =
        testApplication {
            application { verifierModule() }

            val bad = client.get("/challenge")
            assertEquals(HttpStatusCode.BadRequest, bad.status)

            val res = client.get("/challenge?userId=alice")
            assertEquals(HttpStatusCode.OK, res.status)
            val challenge = json.decodeFromString<ChallengeResponse>(res.bodyAsText())
            assertEquals("alice", challenge.userId)
            val decoded = Base64.getUrlDecoder().decode(challenge.nonceBase64)
            assertEquals(32, decoded.size)
            assertTrue(challenge.expiresAtEpochMs > System.currentTimeMillis())
        }

    @Test
    fun `POST enroll accepts valid Android X509 chain with attestation challenge extension`() =
        testApplication {
            application { verifierModule() }

            val challengeRes = client.get("/challenge?userId=alice")
            val challenge = json.decodeFromString<ChallengeResponse>(challengeRes.bodyAsText())
            val nonceBytes = Base64.getUrlDecoder().decode(challenge.nonceBase64)

            val kp = TestCryptoFixtures.generateP256KeyPair()
            val leafCertDer = TestCryptoFixtures.buildSelfSignedX509WithAndroidAttestation(kp, nonceBytes)

            val enrollReq = EnrollRequest(
                userId = "alice",
                alias = "tx-key",
                challengeId = challenge.challengeId,
                platform = "ANDROID",
                securityLevel = "STRONGBOX",
                publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(kp.public.encoded),
                attestation = AttestationDto(
                    type = AttestationType.ANDROID_KEY_ATTESTATION,
                    certificateChainDerBase64 = listOf(Base64.getEncoder().encodeToString(leafCertDer))
                )
            )

            val enrollRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), enrollReq))
            }
            assertEquals(HttpStatusCode.OK, enrollRes.status)
            val body = json.decodeFromString<EnrollResponse>(enrollRes.bodyAsText())
            assertTrue(body.enrolled)
            assertEquals(AttestationStatus.DEV_OR_UNPINNED_ROOT, body.attestationStatus)
        }

    @Test
    fun `POST enroll accepts iOS App Attest CBOR and AttestationType NONE with reason`() =
        testApplication {
            application { verifierModule() }

            val iosChallenge = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=bob").bodyAsText()
            )
            val iosSpki = TestCryptoFixtures.generateIosStyleSpkiDer(TestCryptoFixtures.generateP256KeyPair())
            val cbor = TestCryptoFixtures.buildMinimalIosAppAttestCbor()

            val iosReq = EnrollRequest(
                userId = "bob",
                alias = "ios-key",
                challengeId = iosChallenge.challengeId,
                platform = "IOS",
                securityLevel = "SECURE_ENCLAVE",
                publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(iosSpki),
                attestation = AttestationDto(
                    type = AttestationType.IOS_APP_ATTEST,
                    keyId = "app-attest-key-1",
                    attestationObjectCborBase64 = Base64.getEncoder().encodeToString(cbor)
                )
            )

            val iosRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), iosReq))
            }
            assertEquals(HttpStatusCode.OK, iosRes.status)
            val iosBody = json.decodeFromString<EnrollResponse>(iosRes.bodyAsText())
            assertTrue(iosBody.enrolled)
            assertEquals(AttestationStatus.PARSED_IOS_CBOR, iosBody.attestationStatus)

            // Simulator / unattested flow with explicit reason
            val simChallenge = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=carol").bodyAsText()
            )
            val simReq = EnrollRequest(
                userId = "carol",
                alias = "sim-key",
                challengeId = simChallenge.challengeId,
                platform = "IOS",
                securityLevel = "SECURE_ENCLAVE",
                publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(iosSpki),
                attestation = AttestationDto(
                    type = AttestationType.NONE,
                    reason = "Simulator unsupported"
                )
            )
            val simRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), simReq))
            }
            assertEquals(HttpStatusCode.OK, simRes.status)
            val simBody = json.decodeFromString<EnrollResponse>(simRes.bodyAsText())
            assertTrue(simBody.enrolled)
            assertEquals(AttestationStatus.UNATTESTED, simBody.attestationStatus)
        }

    @Test
    fun `POST enroll rejects userId mismatch and replayed enrollment challenge`() =
        testApplication {
            application { verifierModule() }

            val challenge = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=alice").bodyAsText()
            )
            val kp = TestCryptoFixtures.generateP256KeyPair()

            // Mismatched userId
            val wrongUserReq = EnrollRequest(
                userId = "mallory",
                alias = "k1",
                challengeId = challenge.challengeId,
                platform = "ANDROID",
                securityLevel = "TEE",
                publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(kp.public.encoded),
                attestation = AttestationDto(type = AttestationType.NONE, reason = "test")
            )
            val wrongRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), wrongUserReq))
            }
            assertEquals(HttpStatusCode.BadRequest, wrongRes.status)
            assertFalse(json.decodeFromString<EnrollResponse>(wrongRes.bodyAsText()).enrolled)

            // Valid userId succeeds first time
            val validReq = wrongUserReq.copy(userId = "alice")
            val okRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), validReq))
            }
            assertEquals(HttpStatusCode.OK, okRes.status)

            // Reusing same challengeId fails
            val replayRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(EnrollRequest.serializer(), validReq))
            }
            assertEquals(HttpStatusCode.BadRequest, replayRes.status)
        }
}

internal object TestCryptoFixtures {
    private val P256_SPKI_HEADER = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(),
        0x48, 0xce.toByte(), 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00
    )

    fun generateP256KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    /**
     * Simulates iOS SecKeyCopyExternalRepresentation (65-byte ANSI X9.63) wrapped with P-256 SPKI header.
     */
    fun generateIosStyleSpkiDer(kp: KeyPair): ByteArray {
        val ecPub = kp.public as ECPublicKey
        val x = toFixed32(ecPub.w.affineX)
        val y = toFixed32(ecPub.w.affineY)
        val ansiPoint = byteArrayOf(0x04) + x + y
        return P256_SPKI_HEADER + ansiPoint
    }

    fun signSha256Ecdsa(kp: KeyPair, rawChallenge: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(kp.private)
            update(rawChallenge)
            sign()
        }

    fun buildMinimalIosAppAttestCbor(): ByteArray {
        // CBOR map(3):
        //   "fmt": "apple-appattest"
        //   "attStmt": {}
        //   "authData": 37-byte h'00...'
        val out = ByteArrayOutputStream()
        out.write(0xA3) // map(3)
        writeCborText(out, "fmt")
        writeCborText(out, "apple-appattest")
        writeCborText(out, "attStmt")
        out.write(0xA0) // empty map
        writeCborText(out, "authData")
        val authData = ByteArray(37) { 0x11 }
        out.write(0x58) // byte string (1-byte length)
        out.write(authData.size)
        out.write(authData)
        return out.toByteArray()
    }

    fun buildSelfSignedX509WithAndroidAttestation(kp: KeyPair, challenge: ByteArray): ByteArray {
        // Construct minimal valid DER X.509 v3 certificate containing OID 1.3.6.1.4.1.11129.2.1.17.
        val serial = derInteger(byteArrayOf(0x01))
        val sigAlg = derSequence(
            derOid(byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)) // ecdsaWithSHA256
        )
        val name = derSequence(
            derSet(
                derSequence(
                    derOid(byteArrayOf(0x55, 0x04, 0x03)), // CN
                    derUtf8("Android Keystore Test")
                )
            )
        )
        val validity = derSequence(
            derUtcTime("260101000000Z"),
            derUtcTime("350101000000Z")
        )
        val spki = kp.public.encoded

        val keyDesc = derSequence(
            derInteger(byteArrayOf(0x04)), // attestationVersion
            derEnumerated(1), // TEE
            derInteger(byteArrayOf(0x04)), // keymasterVersion
            derEnumerated(1), // TEE
            derOctetString(challenge)
        )
        val androidExtOid = derOid(
            byteArrayOf(
                0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6.toByte(), 0x79, 0x02, 0x01, 0x11
            ) // 1.3.6.1.4.1.11129.2.1.17
        )
        val extEntry = derSequence(androidExtOid, derOctetString(keyDesc))
        val extensions = derTag(0xA3, derSequence(extEntry))

        val tbsCert = derSequence(
            derTag(0xA0, derInteger(byteArrayOf(0x02))), // v3
            serial,
            sigAlg,
            name,
            validity,
            name,
            spki,
            extensions
        )

        val sigBytes = signSha256Ecdsa(kp, tbsCert)
        val sigBitString = derBitString(sigBytes)
        val certDer = derSequence(tbsCert, sigAlg, sigBitString)

        // Sanity parse via JDK CertificateFactory
        CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
        return certDer
    }

    private fun toFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }

    private fun writeCborText(out: ByteArrayOutputStream, text: String) {
        val bytes = text.encodeToByteArray()
        require(bytes.size < 24)
        out.write(0x60 or bytes.size)
        out.write(bytes)
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val len = content.size
        val lenBytes = when {
            len < 0x80 -> byteArrayOf(len.toByte())
            len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
            else -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
        }
        return byteArrayOf(tag.toByte()) + lenBytes + content
    }

    private fun derSequence(vararg parts: ByteArray): ByteArray {
        val body = parts.fold(ByteArray(0)) { acc, b -> acc + b }
        return derTag(0x30, body)
    }

    private fun derSet(vararg parts: ByteArray): ByteArray {
        val body = parts.fold(ByteArray(0)) { acc, b -> acc + b }
        return derTag(0x31, body)
    }

    private fun derInteger(value: ByteArray): ByteArray = derTag(0x02, value)
    private fun derEnumerated(value: Int): ByteArray = derTag(0x0A, byteArrayOf(value.toByte()))
    private fun derOctetString(value: ByteArray): ByteArray = derTag(0x04, value)
    private fun derOid(value: ByteArray): ByteArray = derTag(0x06, value)
    private fun derUtf8(value: String): ByteArray = derTag(0x0C, value.encodeToByteArray())
    private fun derUtcTime(value: String): ByteArray = derTag(0x17, value.encodeToByteArray())
    private fun derBitString(value: ByteArray): ByteArray = derTag(0x03, byteArrayOf(0x00) + value)
}
