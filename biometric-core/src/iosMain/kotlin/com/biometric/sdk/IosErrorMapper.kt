package com.biometric.sdk

import platform.Foundation.NSError
import platform.LocalAuthentication.LAErrorAuthenticationFailed
import platform.LocalAuthentication.LAErrorBiometryLockout
import platform.LocalAuthentication.LAErrorBiometryNotAvailable
import platform.LocalAuthentication.LAErrorBiometryNotEnrolled
import platform.LocalAuthentication.LAErrorSystemCancel
import platform.LocalAuthentication.LAErrorUserCancel
import platform.LocalAuthentication.LAErrorUserFallback
import platform.Security.errSecAuthFailed
import platform.Security.errSecDuplicateItem
import platform.Security.errSecItemNotFound

internal object IosErrorMapper {
    fun mapOSStatus(status: Int, domainChanged: Boolean = false): BiometricError =
        when (status) {
            errSecItemNotFound -> BiometricError.KeyNotFound
            errSecDuplicateItem -> BiometricError.KeyAlreadyExists
            errSecAuthFailed -> {
                if (domainChanged) {
                    BiometricError.KeyPermanentlyInvalidated
                } else {
                    BiometricError.PlatformError(
                        code = status,
                        message = "Keychain authentication failed ($status)"
                    )
                }
            }
            else -> BiometricError.PlatformError(code = status, message = "Security framework error ($status)")
        }

    fun mapNSError(error: NSError?, domainChanged: Boolean = false): BiometricError {
        if (error == null) {
            return BiometricError.PlatformError(code = -1, message = "Unknown Apple authentication error")
        }
        if (domainChanged) {
            return BiometricError.KeyPermanentlyInvalidated
        }
        val code = error.code
        val message = error.localizedDescription.takeIf { it.isNotBlank() } ?: "Apple error ($code)"
        return when (code) {
            LAErrorUserCancel,
            LAErrorSystemCancel -> BiometricError.UserCancelled
            LAErrorUserFallback -> BiometricError.NegativeButtonPressed
            LAErrorBiometryLockout -> BiometricError.BiometricLockout(isPermanent = true)
            LAErrorBiometryNotEnrolled -> BiometricError.NotEnrolled
            LAErrorBiometryNotAvailable -> BiometricError.HardwareUnavailable
            LAErrorAuthenticationFailed -> BiometricError.PlatformError(
                code = code.toInt(),
                message = message
            )
            errSecItemNotFound.toLong() -> BiometricError.KeyNotFound
            errSecDuplicateItem.toLong() -> BiometricError.KeyAlreadyExists
            errSecAuthFailed.toLong() -> BiometricError.PlatformError(
                code = code.toInt(),
                message = message
            )
            else -> BiometricError.PlatformError(code = code.toInt(), message = message)
        }
    }
}
