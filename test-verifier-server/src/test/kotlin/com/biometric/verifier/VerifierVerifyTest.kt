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
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class VerifierVerifyTest {

    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun `end-to-end Android and iOS SPKI and DER signature verification plus replay protection`() =
        testApplication {
            application { verifierModule() }

            // 1. Android key enroll + sign + verify + replay reject
            val androidKp = TestCryptoFixtures.generateP256KeyPair()
            val androidEnrollChal = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=user-android").bodyAsText()
            )
            val androidCert = TestCryptoFixtures.buildSelfSignedX509WithAndroidAttestation(
                androidKp,
                Base64.getUrlDecoder().decode(androidEnrollChal.nonceBase64)
            )
            val androidEnrollRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        EnrollRequest.serializer(),
                        EnrollRequest(
                            userId = "user-android",
                            alias = "k-android",
                            challengeId = androidEnrollChal.challengeId,
                            platform = "ANDROID",
                            securityLevel = "STRONGBOX",
                            publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(androidKp.public.encoded),
                            attestation = AttestationDto(
                                type = AttestationType.ANDROID_KEY_ATTESTATION,
                                certificateChainDerBase64 = listOf(Base64.getEncoder().encodeToString(androidCert))
                            )
                        )
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, androidEnrollRes.status)

            val signChal = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=user-android").bodyAsText()
            )
            val rawNonce = Base64.getUrlDecoder().decode(signChal.nonceBase64)
            val androidSig = TestCryptoFixtures.signSha256Ecdsa(androidKp, rawNonce)

            val verifyReq = VerifyRequest(
                userId = "user-android",
                alias = "k-android",
                challengeId = signChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(androidSig)
            )

            val firstVerify = json.decodeFromString<VerifyResponse>(
                client.post("/verify") {
                    contentType(ContentType.Application.Json)
                    setBody(json.encodeToString(VerifyRequest.serializer(), verifyReq))
                }.bodyAsText()
            )
            assertTrue(firstVerify.verified)

            // Replay attempt with exact same challengeId and signature must fail
            val replayVerify = json.decodeFromString<VerifyResponse>(
                client.post("/verify") {
                    contentType(ContentType.Application.Json)
                    setBody(json.encodeToString(VerifyRequest.serializer(), verifyReq))
                }.bodyAsText()
            )
            assertFalse(replayVerify.verified)

            // 2. iOS-style 65-byte ANSI X9.63 point wrapped to 91-byte SPKI + DER signature
            val iosKp = TestCryptoFixtures.generateP256KeyPair()
            val iosSpki = TestCryptoFixtures.generateIosStyleSpkiDer(iosKp)
            val iosEnrollChal = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=user-ios").bodyAsText()
            )
            val iosEnrollRes = client.post("/enroll") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        EnrollRequest.serializer(),
                        EnrollRequest(
                            userId = "user-ios",
                            alias = "k-ios",
                            challengeId = iosEnrollChal.challengeId,
                            platform = "IOS",
                            securityLevel = "SECURE_ENCLAVE",
                            publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(iosSpki),
                            attestation = AttestationDto(
                                type = AttestationType.IOS_APP_ATTEST,
                                keyId = "ios-key-1",
                                attestationObjectCborBase64 = Base64.getEncoder()
                                    .encodeToString(TestCryptoFixtures.buildMinimalIosAppAttestCbor())
                            )
                        )
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, iosEnrollRes.status)

            val iosSignChal = json.decodeFromString<ChallengeResponse>(
                client.get("/challenge?userId=user-ios").bodyAsText()
            )
            val iosSig = TestCryptoFixtures.signSha256Ecdsa(
                iosKp,
                Base64.getUrlDecoder().decode(iosSignChal.nonceBase64)
            )
            val iosVerify = json.decodeFromString<VerifyResponse>(
                client.post("/verify") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        json.encodeToString(
                            VerifyRequest.serializer(),
                            VerifyRequest(
                                userId = "user-ios",
                                alias = "k-ios",
                                challengeId = iosSignChal.challengeId,
                                signatureDerBase64 = Base64.getEncoder().encodeToString(iosSig)
                            )
                        )
                    )
                }.bodyAsText()
            )
            assertTrue(iosVerify.verified)
        }

    @Test
    fun `rejects expired challenge after 60s TTL and tampered signature`() {
        var fakeClockMs = 1_000_000L
        val service = VerifierService(clockEpochMs = { fakeClockMs }, challengeTtlMs = 60_000L)

        val kp = TestCryptoFixtures.generateP256KeyPair()
        val enrollChal = service.issueChallenge("u1")
        val enrollRes = service.enrollKey(
            EnrollRequest(
                userId = "u1",
                alias = "k1",
                challengeId = enrollChal.challengeId,
                platform = "ANDROID",
                securityLevel = "TEE",
                publicKeySpkiDerBase64 = Base64.getEncoder().encodeToString(kp.public.encoded),
                attestation = AttestationDto(type = AttestationType.NONE, reason = "unit-test")
            )
        )
        assertTrue(enrollRes.enrolled)

        // Advance past 60s TTL -> rejected
        val expiredChal = service.issueChallenge("u1")
        val expiredSig = TestCryptoFixtures.signSha256Ecdsa(
            kp,
            Base64.getUrlDecoder().decode(expiredChal.nonceBase64)
        )
        fakeClockMs += 60_001L
        val expiredVerify = service.verifySignature(
            VerifyRequest(
                userId = "u1",
                alias = "k1",
                challengeId = expiredChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(expiredSig)
            )
        )
        assertFalse(expiredVerify.verified)

        // Valid challenge with wrong signature -> rejected and challenge still burned
        val freshChal = service.issueChallenge("u1")
        val wrongKp = TestCryptoFixtures.generateP256KeyPair()
        val wrongSig = TestCryptoFixtures.signSha256Ecdsa(
            wrongKp,
            Base64.getUrlDecoder().decode(freshChal.nonceBase64)
        )
        val wrongVerify = service.verifySignature(
            VerifyRequest(
                userId = "u1",
                alias = "k1",
                challengeId = freshChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(wrongSig)
            )
        )
        assertFalse(wrongVerify.verified)

        // Reusing burned challenge even with correct signature fails
        val rightSig = TestCryptoFixtures.signSha256Ecdsa(
            kp,
            Base64.getUrlDecoder().decode(freshChal.nonceBase64)
        )
        val burnedVerify = service.verifySignature(
            VerifyRequest(
                userId = "u1",
                alias = "k1",
                challengeId = freshChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(rightSig)
            )
        )
        assertFalse(burnedVerify.verified)

        // Tampered DER signature bytes signed by the right key must fail verification
        val tamperChal = service.issueChallenge("u1")
        val validSigForTamper = TestCryptoFixtures.signSha256Ecdsa(
            kp,
            Base64.getUrlDecoder().decode(tamperChal.nonceBase64)
        )
        val mutatedSig = validSigForTamper.copyOf().apply {
            this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte()
        }
        val tamperedVerify = service.verifySignature(
            VerifyRequest(
                userId = "u1",
                alias = "k1",
                challengeId = tamperChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(mutatedSig)
            )
        )
        assertFalse(tamperedVerify.verified)

        // Wrong userId on verify must fail
        val mismatchUserChal = service.issueChallenge("u1")
        val mismatchSig = TestCryptoFixtures.signSha256Ecdsa(
            kp,
            Base64.getUrlDecoder().decode(mismatchUserChal.nonceBase64)
        )
        val wrongUserVerify = service.verifySignature(
            VerifyRequest(
                userId = "u2",
                alias = "k1",
                challengeId = mismatchUserChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(mismatchSig)
            )
        )
        assertFalse(wrongUserVerify.verified)

        // Unregistered alias on verify must fail
        val unknownAliasChal = service.issueChallenge("u1")
        val unknownAliasVerify = service.verifySignature(
            VerifyRequest(
                userId = "u1",
                alias = "missing-alias",
                challengeId = unknownAliasChal.challengeId,
                signatureDerBase64 = Base64.getEncoder().encodeToString(mismatchSig)
            )
        )
        assertFalse(unknownAliasVerify.verified)
    }
}
