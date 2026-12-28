package com.biometric.sdk

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricPrompt

internal object AndroidErrorMapper {
    fun mapPromptError(errorCode: Int, message: CharSequence?): BiometricError {
        val text = message?.toString()?.takeIf { it.isNotBlank() } ?: "Biometric prompt error ($errorCode)"
        return when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_CANCELED -> BiometricError.UserCancelled
            BiometricPrompt.ERROR_NEGATIVE_BUTTON -> BiometricError.NegativeButtonPressed
            BiometricPrompt.ERROR_LOCKOUT -> BiometricError.BiometricLockout(isPermanent = false)
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> BiometricError.BiometricLockout(isPermanent = true)
            BiometricPrompt.ERROR_NO_BIOMETRICS -> BiometricError.NotEnrolled
            BiometricPrompt.ERROR_HW_NOT_PRESENT,
            BiometricPrompt.ERROR_HW_UNAVAILABLE,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL,
            BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED -> BiometricError.HardwareUnavailable
            else -> BiometricError.PlatformError(code = errorCode, message = text)
        }
    }

    fun mapException(throwable: Throwable): BiometricError {
        if (throwable is KeyPermanentlyInvalidatedException) {
            return BiometricError.KeyPermanentlyInvalidated
        }
        if (throwable is StrongBoxUnavailableException) {
            return BiometricError.StrongBoxUnavailable
        }
        val msg = throwable.message?.takeIf { it.isNotBlank() }
            ?: throwable::class.simpleName
            ?: "Platform security exception"
        return BiometricError.PlatformError(code = -1, message = msg)
    }
}
