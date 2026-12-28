package com.biometric.sdk

import androidx.biometric.BiometricManager

internal object AndroidCapabilityMapper {
    fun mapCapability(
        sdkInt: Int,
        canAuthenticateResult: Int,
        hasFingerprintFeature: Boolean,
        hasFaceFeature: Boolean,
        hasStrongBoxFeature: Boolean
    ): BiometricCapability {
        if (sdkInt < 28) {
            return BiometricCapability(
                isAvailable = false,
                biometricType = BiometricType.NONE,
                supportedSecurityLevel = HardwareSecurityLevel.NONE,
                unavailabilityReason = UnavailabilityReason.UNSUPPORTED_OS
            )
        }

        val unavailability = when (canAuthenticateResult) {
            BiometricManager.BIOMETRIC_SUCCESS -> null
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> UnavailabilityReason.NO_HARDWARE
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> UnavailabilityReason.HARDWARE_UNAVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> UnavailabilityReason.NOT_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> UnavailabilityReason.SECURITY_UPDATE_REQUIRED
            else -> UnavailabilityReason.HARDWARE_UNAVAILABLE
        }

        val isAvailable = unavailability == null

        val biometricType = when {
            !isAvailable && unavailability == UnavailabilityReason.NO_HARDWARE -> BiometricType.NONE
            hasFingerprintFeature && hasFaceFeature -> BiometricType.MULTIPLE
            hasFaceFeature -> BiometricType.FACE
            hasFingerprintFeature -> BiometricType.FINGERPRINT
            isAvailable -> BiometricType.MULTIPLE
            else -> BiometricType.NONE
        }

        val securityLevel = when {
            !isAvailable && unavailability == UnavailabilityReason.NO_HARDWARE -> HardwareSecurityLevel.NONE
            hasStrongBoxFeature -> HardwareSecurityLevel.STRONGBOX
            else -> HardwareSecurityLevel.TEE
        }

        return BiometricCapability(
            isAvailable = isAvailable,
            biometricType = biometricType,
            supportedSecurityLevel = securityLevel,
            unavailabilityReason = unavailability
        )
    }
}
