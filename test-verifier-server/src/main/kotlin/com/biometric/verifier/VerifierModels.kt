package com.biometric.verifier

import kotlinx.serialization.Serializable
import java.security.PublicKey

@Serializable
data class ChallengeResponse(
    val challengeId: String,
    val userId: String,
    val nonceBase64: String,
    val expiresAtEpochMs: Long
)

@Serializable
data class AttestationDto(
    val type: AttestationType,
    val certificateChainDerBase64: List<String>? = null,
    val keyId: String? = null,
    val attestationObjectCborBase64: String? = null,
    val reason: String? = null
)

@Serializable
enum class AttestationType {
    ANDROID_KEY_ATTESTATION,
    IOS_APP_ATTEST,
    NONE
}

@Serializable
data class EnrollRequest(
    val userId: String,
    val alias: String,
    val challengeId: String,
    val platform: String,
    val securityLevel: String,
    val publicKeySpkiDerBase64: String,
    val attestation: AttestationDto
)

@Serializable
enum class AttestationStatus {
    VERIFIED_CHAIN,
    DEV_OR_UNPINNED_ROOT,
    PARSED_IOS_CBOR,
    UNATTESTED,
    REJECTED
}

@Serializable
data class EnrollResponse(
    val enrolled: Boolean,
    val attestationStatus: AttestationStatus,
    val securityLevel: String,
    val summary: String,
    val reason: String? = null
)

@Serializable
data class VerifyRequest(
    val userId: String,
    val alias: String,
    val challengeId: String,
    val signatureDerBase64: String
)

@Serializable
data class VerifyResponse(
    val verified: Boolean,
    val reason: String
)

@Serializable
data class ErrorResponse(
    val error: String
)

data class ChallengeRecord(
    val challengeId: String,
    val userId: String,
    val nonceBase64: String,
    val nonceBytes: ByteArray,
    val expiresAtEpochMs: Long,
    @Volatile var used: Boolean = false
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ChallengeRecord) return false
        return challengeId == other.challengeId &&
            userId == other.userId &&
            nonceBase64 == other.nonceBase64 &&
            nonceBytes.contentEquals(other.nonceBytes) &&
            expiresAtEpochMs == other.expiresAtEpochMs &&
            used == other.used
    }

    override fun hashCode(): Int {
        var result = challengeId.hashCode()
        result = 31 * result + userId.hashCode()
        result = 31 * result + nonceBase64.hashCode()
        result = 31 * result + nonceBytes.contentHashCode()
        result = 31 * result + expiresAtEpochMs.hashCode()
        result = 31 * result + used.hashCode()
        return result
    }
}

data class RegisteredKeyRecord(
    val key: Pair<String, String>,
    val publicKey: PublicKey,
    val publicKeySpkiDer: ByteArray,
    val platform: String,
    val securityLevel: String,
    val attestationStatus: AttestationStatus,
    val attestationSummary: String,
    val enrolledAtEpochMs: Long
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RegisteredKeyRecord) return false
        return key == other.key &&
            publicKeySpkiDer.contentEquals(other.publicKeySpkiDer) &&
            platform == other.platform &&
            securityLevel == other.securityLevel &&
            attestationStatus == other.attestationStatus &&
            attestationSummary == other.attestationSummary &&
            enrolledAtEpochMs == other.enrolledAtEpochMs
    }

    override fun hashCode(): Int {
        var result = key.hashCode()
        result = 31 * result + publicKeySpkiDer.contentHashCode()
        result = 31 * result + platform.hashCode()
        result = 31 * result + securityLevel.hashCode()
        result = 31 * result + attestationStatus.hashCode()
        result = 31 * result + attestationSummary.hashCode()
        result = 31 * result + enrolledAtEpochMs.hashCode()
        return result
    }
}
