package com.biometric.sdk

/**
 * Unified cross-platform interface for biometric availability checks and authentication.
 */
interface BiometricAuthenticator {
    /**
     * Checks whether biometric authentication is available on the current device.
     */
    fun checkAvailability(allowDeviceCredential: Boolean = false): BiometricAvailability

    /**
     * Prompts the user for biometric authentication (and optional cryptographic operation).
     */
    suspend fun authenticate(request: BiometricAuthRequest): BiometricAuthResult
}
