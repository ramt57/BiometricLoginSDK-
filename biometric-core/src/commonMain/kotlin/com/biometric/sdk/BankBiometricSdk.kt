package com.biometric.sdk

import com.biometric.sdk.internal.redactedBytes
import com.biometric.sdk.internal.redactedChain

/**
 * Primary entry point for hardware-backed biometric key enrollment and cryptographic challenge signing.
 *
 * Every public operation is non-blocking and returns a typed [BiometricResult] or [BiometricCapability]
 * without leaking raw platform exceptions across the public boundary.
 */
interface BankBiometricSdk {
    suspend fun checkCapability(): BiometricCapability

    suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig = EnrollmentConfig()
    ): BiometricResult<EnrollmentArtifact>

    suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge>

    suspend fun hasKey(alias: String): BiometricResult<Boolean>

    suspend fun revokeKey(alias: String): BiometricResult<Unit>
}

enum class BiometricType {
    FACE,
    FINGERPRINT,
    MULTIPLE,
    NONE
}

enum class HardwareSecurityLevel {
    STRONGBOX,
    TEE,
    SECURE_ENCLAVE,
    NONE
}

enum class UnavailabilityReason {
    NO_HARDWARE,
    HARDWARE_UNAVAILABLE,
    NOT_ENROLLED,
    SECURITY_UPDATE_REQUIRED,
    UNSUPPORTED_OS
}

enum class KeyAlgorithm {
    ECDSA_P256_SHA256
}

data class BiometricCapability(
    val isAvailable: Boolean,
    val biometricType: BiometricType,
    val supportedSecurityLevel: HardwareSecurityLevel,
    val unavailabilityReason: UnavailabilityReason? = null
)

data class EnrollmentConfig(
    val requireStrongBox: Boolean = false,
    val overwriteExisting: Boolean = false,
    val requestAttestation: Boolean = true
)

data class EnrollmentArtifact(
    val alias: String,
    val publicKeySpkiDer: ByteArray,
    val algorithm: KeyAlgorithm,
    val securityLevel: HardwareSecurityLevel,
    val attestation: AttestationPayload
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EnrollmentArtifact) return false
        return alias == other.alias &&
            publicKeySpkiDer.contentEquals(other.publicKeySpkiDer) &&
            algorithm == other.algorithm &&
            securityLevel == other.securityLevel &&
            attestation == other.attestation
    }

    override fun hashCode(): Int {
        var result = alias.hashCode()
        result = 31 * result + publicKeySpkiDer.contentHashCode()
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + securityLevel.hashCode()
        result = 31 * result + attestation.hashCode()
        return result
    }

    override fun toString(): String =
        "EnrollmentArtifact(alias=$alias, publicKeySpkiDer=${redactedBytes(publicKeySpkiDer)}, " +
            "algorithm=$algorithm, securityLevel=$securityLevel, attestation=$attestation)"
}

sealed interface AttestationPayload {
    data class AndroidKeyAttestation(
        val certificateChainDer: List<ByteArray>
    ) : AttestationPayload {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is AndroidKeyAttestation) return false
            if (certificateChainDer.size != other.certificateChainDer.size) return false
            return certificateChainDer.indices.all { idx ->
                certificateChainDer[idx].contentEquals(other.certificateChainDer[idx])
            }
        }

        override fun hashCode(): Int =
            certificateChainDer.fold(1) { acc, bytes -> 31 * acc + bytes.contentHashCode() }

        override fun toString(): String =
            "AndroidKeyAttestation(certificateChainDer=${redactedChain(certificateChainDer)})"
    }

    data class IosAppAttest(
        val keyId: String,
        val attestationObjectCbor: ByteArray
    ) : AttestationPayload {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IosAppAttest) return false
            return keyId == other.keyId &&
                attestationObjectCbor.contentEquals(other.attestationObjectCbor)
        }

        override fun hashCode(): Int =
            31 * keyId.hashCode() + attestationObjectCbor.contentHashCode()

        override fun toString(): String =
            "IosAppAttest(keyId=[REDACTED], attestationObjectCbor=${redactedBytes(attestationObjectCbor)})"
    }

    data class None(val reason: String) : AttestationPayload
}

data class PromptConfig(
    val title: String,
    val subtitle: String? = null,
    val description: String? = null,
    val negativeButtonText: String,
    val confirmationRequired: Boolean = true
)

data class SignedChallenge(
    val alias: String,
    val signatureDer: ByteArray,
    val algorithm: KeyAlgorithm
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedChallenge) return false
        return alias == other.alias &&
            signatureDer.contentEquals(other.signatureDer) &&
            algorithm == other.algorithm
    }

    override fun hashCode(): Int {
        var result = alias.hashCode()
        result = 31 * result + signatureDer.contentHashCode()
        result = 31 * result + algorithm.hashCode()
        return result
    }

    override fun toString(): String =
        "SignedChallenge(alias=$alias, signatureDer=${redactedBytes(signatureDer)}, algorithm=$algorithm)"
}

sealed interface BiometricResult<out T> {
    data class Success<T>(val value: T) : BiometricResult<T>
    data class Failure(val error: BiometricError) : BiometricResult<Nothing>
}

sealed interface BiometricError {
    data object KeyPermanentlyInvalidated : BiometricError
    data object KeyNotFound : BiometricError
    data object KeyAlreadyExists : BiometricError
    data object NotEnrolled : BiometricError
    data object HardwareUnavailable : BiometricError
    data object StrongBoxUnavailable : BiometricError
    data class BiometricLockout(val isPermanent: Boolean) : BiometricError
    data object UserCancelled : BiometricError
    data object NegativeButtonPressed : BiometricError
    data object PromptAlreadyInProgress : BiometricError
    data class InvalidInput(val reason: String) : BiometricError
    data class PlatformError(val code: Int, val message: String) : BiometricError
}
