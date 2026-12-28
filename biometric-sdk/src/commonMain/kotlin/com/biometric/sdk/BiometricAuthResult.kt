package com.biometric.sdk

/**
 * Platform-agnostic error codes for biometric authentication failures.
 */
enum class BiometricErrorCode {
    LOCKOUT,
    LOCKOUT_PERMANENT,
    NO_HARDWARE,
    NONE_ENROLLED,
    USER_CANCELED,
    NEGATIVE_BUTTON,
    CRYPTO_ERROR,
    INVALID_CONTEXT,
    UNKNOWN
}

/**
 * Outcome of a biometric authentication attempt.
 */
sealed interface BiometricAuthResult {
    data class Success(val cryptoOutput: ByteArray? = null) : BiometricAuthResult {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Success) return false
            return when {
                cryptoOutput == null && other.cryptoOutput == null -> true
                cryptoOutput != null && other.cryptoOutput != null ->
                    cryptoOutput.contentEquals(other.cryptoOutput)
                else -> false
            }
        }

        override fun hashCode(): Int = cryptoOutput?.contentHashCode() ?: 0
    }

    data object Cancelled : BiometricAuthResult

    data object Failed : BiometricAuthResult

    data class Error(
        val code: BiometricErrorCode,
        val message: String
    ) : BiometricAuthResult
}
