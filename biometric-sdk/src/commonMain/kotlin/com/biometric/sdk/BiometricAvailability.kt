package com.biometric.sdk

/**
 * Supported biometric modality types.
 */
enum class BiometricType {
    FINGERPRINT,
    FACE,
    IRIS,
    UNKNOWN
}

/**
 * Reasons why biometric authentication may be unavailable on the device.
 */
enum class UnavailableReason {
    NO_HARDWARE,
    HARDWARE_UNAVAILABLE,
    NONE_ENROLLED,
    SECURITY_UPDATE_REQUIRED,
    PERMISSION_DENIED,
    UNKNOWN
}

/**
 * Represents whether biometric authentication is available on the current device.
 */
sealed interface BiometricAvailability {
    data class Available(val biometricTypes: Set<BiometricType> = emptySet()) : BiometricAvailability
    data class Unavailable(val reason: UnavailableReason) : BiometricAvailability
}
