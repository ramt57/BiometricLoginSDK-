package com.biometric.sdk

import androidx.biometric.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AndroidBiometricAuthenticatorTest {

    @Test
    fun `request rejects blank title`() {
        assertThrows(IllegalArgumentException::class.java) {
            BiometricAuthRequest(title = "   ")
        }
    }

    @Test
    fun `request rejects blank negativeButtonText when device credential disabled`() {
        assertThrows(IllegalArgumentException::class.java) {
            BiometricAuthRequest(title = "Sign in", negativeButtonText = "", allowDeviceCredential = false)
        }
    }

    @Test
    fun `user cancel maps to Cancelled`() {
        val result = AndroidBiometricAuthenticator.mapError(
            BiometricPrompt.ERROR_USER_CANCELED,
            "Canceled"
        )
        assertEquals(BiometricAuthResult.Cancelled, result)
    }

    @Test
    fun `lockout maps to LOCKOUT error`() {
        val result = AndroidBiometricAuthenticator.mapError(
            BiometricPrompt.ERROR_LOCKOUT,
            "Too many attempts"
        )
        assertEquals(
            BiometricAuthResult.Error(BiometricErrorCode.LOCKOUT, "Too many attempts"),
            result
        )
    }
}
