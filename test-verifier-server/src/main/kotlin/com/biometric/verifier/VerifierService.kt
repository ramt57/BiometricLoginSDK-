package com.biometric.verifier

import java.security.KeyFactory
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

class VerifierService(
    private val clockEpochMs: () -> Long = { System.currentTimeMillis() },
    private val challengeTtlMs: Long = 60_000L
) {
    private val random = SecureRandom()
    private val challenges = ConcurrentHashMap<String, ChallengeRecord>()
    private val registeredKeys = ConcurrentHashMap<Pair<String, String>, RegisteredKeyRecord>()

    fun issueChallenge(userId: String): ChallengeResponse {
        require(userId.isNotBlank()) { "userId must not be blank" }
        val nonce = ByteArray(32).also { random.nextBytes(it) }
        val nonceBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(nonce)
        val challengeId = UUID.randomUUID().toString()
        val expiresAt = clockEpochMs() + challengeTtlMs
        val record = ChallengeRecord(
            challengeId = challengeId,
            userId = userId,
            nonceBase64 = nonceBase64,
            nonceBytes = nonce,
            expiresAtEpochMs = expiresAt,
            used = false
        )
        challenges[challengeId] = record
        return ChallengeResponse(
            challengeId = challengeId,
            userId = userId,
            nonceBase64 = nonceBase64,
            expiresAtEpochMs = expiresAt
        )
    }

    fun enrollKey(request: EnrollRequest): EnrollResponse {
        if (request.userId.isBlank() || request.alias.isBlank() || request.challengeId.isBlank()) {
            return EnrollResponse(
                enrolled = false,
                attestationStatus = AttestationStatus.REJECTED,
                securityLevel = request.securityLevel,
                summary = "Missing required enrollment fields",
                reason = "userId, alias, and challengeId must not be blank"
            )
        }

        val challenge = consumeChallenge(request.challengeId, request.userId)
            ?: return EnrollResponse(
                enrolled = false,
                attestationStatus = AttestationStatus.REJECTED,
                securityLevel = request.securityLevel,
                summary = "Challenge invalid, expired, mismatched userId, or already used",
                reason = "Invalid, expired, user-mismatched, or already used challengeId"
            )

        val spkiDer = try {
            AttestationVerifier.decodeBase64Flexible(request.publicKeySpkiDerBase64)
        } catch (e: Exception) {
            return EnrollResponse(
                enrolled = false,
                attestationStatus = AttestationStatus.REJECTED,
                securityLevel = request.securityLevel,
                summary = "Invalid Base64 publicKeySpkiDer",
                reason = "Malformed Base64 publicKeySpkiDerBase64: ${e.message}"
            )
        }

        val publicKey = parseP256SpkiPublicKey(spkiDer)
            ?: return EnrollResponse(
                enrolled = false,
                attestationStatus = AttestationStatus.REJECTED,
                securityLevel = request.securityLevel,
                summary = "Invalid X.509 SPKI DER EC P-256 public key",
                reason = "Public key is not a valid 91-byte X.509 SPKI DER EC P-256 key"
            )

        val attestationCheck = AttestationVerifier.verify(
            platform = request.platform,
            attestation = request.attestation,
            expectedPublicKeySpkiDer = spkiDer,
            expectedChallenge = challenge.nonceBytes
        )
        if (!attestationCheck.accepted) {
            return EnrollResponse(
                enrolled = false,
                attestationStatus = AttestationStatus.REJECTED,
                securityLevel = request.securityLevel,
                summary = attestationCheck.summary,
                reason = attestationCheck.reason
            )
        }

        val recordKey = request.userId to request.alias
        registeredKeys[recordKey] = RegisteredKeyRecord(
            key = recordKey,
            publicKey = publicKey,
            publicKeySpkiDer = spkiDer,
            platform = request.platform.uppercase(),
            securityLevel = request.securityLevel,
            attestationStatus = attestationCheck.status,
            attestationSummary = attestationCheck.summary,
            enrolledAtEpochMs = clockEpochMs()
        )

        return EnrollResponse(
            enrolled = true,
            attestationStatus = attestationCheck.status,
            securityLevel = request.securityLevel,
            summary = attestationCheck.summary
        )
    }

    fun verifySignature(request: VerifyRequest): VerifyResponse {
        if (request.userId.isBlank() || request.alias.isBlank() || request.challengeId.isBlank()) {
            return VerifyResponse(verified = false, reason = "userId, alias, and challengeId must not be blank")
        }

        val challenge = consumeChallenge(request.challengeId, request.userId)
            ?: return VerifyResponse(
                verified = false,
                reason = "Challenge is unknown, expired, user-mismatched, or already used (replay rejected)"
            )

        val registered = registeredKeys[request.userId to request.alias]
            ?: return VerifyResponse(
                verified = false,
                reason = "No registered public key for (${request.userId}, ${request.alias})"
            )

        val signatureDer = try {
            AttestationVerifier.decodeBase64Flexible(request.signatureDerBase64)
        } catch (e: Exception) {
            return VerifyResponse(verified = false, reason = "Malformed Base64 signature: ${e.message}")
        }

        val valid = try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(registered.publicKey)
                update(challenge.nonceBytes)
                verify(signatureDer)
            }
        } catch (e: Exception) {
            return VerifyResponse(verified = false, reason = "ECDSA signature verification failed: ${e.message}")
        }

        return if (valid) {
            VerifyResponse(verified = true, reason = "SHA256withECDSA DER signature verified")
        } else {
            VerifyResponse(verified = false, reason = "Invalid ECDSA signature")
        }
    }

    private fun consumeChallenge(challengeId: String, userId: String): ChallengeRecord? {
        val record = challenges[challengeId] ?: return null
        synchronized(record) {
            if (record.used) return null
            if (record.userId != userId) return null
            if (clockEpochMs() > record.expiresAtEpochMs) return null
            record.used = true
            return record
        }
    }

    private fun parseP256SpkiPublicKey(spkiDer: ByteArray): PublicKey? {
        if (spkiDer.size != 91) return null
        return try {
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
            val ecKey = key as? ECPublicKey ?: return null
            if (ecKey.params.curve.field.fieldSize != 256) return null
            key
        } catch (_: Exception) {
            null
        }
    }
}
