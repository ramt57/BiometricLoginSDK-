package com.biometric.sdk

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Test

class AndroidErrorMapperTest {

    @Test
    fun `maps BiometricPrompt error codes to exhaustive BiometricError cases`() {
        assertEquals(
            BiometricError.UserCancelled,
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_USER_CANCELED, "cancel")
        )
        assertEquals(
            BiometricError.UserCancelled,
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_CANCELED, "sys cancel")
        )
        assertEquals(
            BiometricError.NegativeButtonPressed,
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_NEGATIVE_BUTTON, "Use MPIN")
        )
        assertEquals(
            BiometricError.BiometricLockout(isPermanent = false),
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_LOCKOUT, "lockout")
        )
        assertEquals(
            BiometricError.BiometricLockout(isPermanent = true),
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_LOCKOUT_PERMANENT, "perm lockout")
        )
        assertEquals(
            BiometricError.NotEnrolled,
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_NO_BIOMETRICS, "none")
        )
        assertEquals(
            BiometricError.HardwareUnavailable,
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_HW_UNAVAILABLE, "hw")
        )
        assertEquals(
            BiometricError.PlatformError(BiometricPrompt.ERROR_TIMEOUT, "timeout"),
            AndroidErrorMapper.mapPromptError(BiometricPrompt.ERROR_TIMEOUT, "timeout")
        )
    }

    @Test
    fun `maps KeyPermanentlyInvalidatedException and StrongBoxUnavailableException`() {
        assertEquals(
            BiometricError.KeyPermanentlyInvalidated,
            AndroidErrorMapper.mapException(KeyPermanentlyInvalidatedException("changed"))
        )
        assertEquals(
            BiometricError.StrongBoxUnavailable,
            AndroidErrorMapper.mapException(StrongBoxUnavailableException("no strongbox"))
        )
        assertEquals(
            BiometricError.PlatformError(-1, "unexpected"),
            AndroidErrorMapper.mapException(IllegalStateException("unexpected"))
        )
    }
}
