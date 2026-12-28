package com.biometric.sdk

import androidx.biometric.BiometricManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCapabilityMapperTest {

    @Test
    fun `maps BIOMETRIC_SUCCESS with StrongBox and multiple modalities`() {
        val cap = AndroidCapabilityMapper.mapCapability(
            sdkInt = 34,
            canAuthenticateResult = BiometricManager.BIOMETRIC_SUCCESS,
            hasFingerprintFeature = true,
            hasFaceFeature = true,
            hasStrongBoxFeature = true
        )
        assertTrue(cap.isAvailable)
        assertEquals(BiometricType.MULTIPLE, cap.biometricType)
        assertEquals(HardwareSecurityLevel.STRONGBOX, cap.supportedSecurityLevel)
        assertNull(cap.unavailabilityReason)
    }

    @Test
    fun `maps TEE fallback when StrongBox feature is absent`() {
        val cap = AndroidCapabilityMapper.mapCapability(
            sdkInt = 30,
            canAuthenticateResult = BiometricManager.BIOMETRIC_SUCCESS,
            hasFingerprintFeature = true,
            hasFaceFeature = false,
            hasStrongBoxFeature = false
        )
        assertTrue(cap.isAvailable)
        assertEquals(BiometricType.FINGERPRINT, cap.biometricType)
        assertEquals(HardwareSecurityLevel.TEE, cap.supportedSecurityLevel)
    }

    @Test
    fun `maps unavailable statuses and unsupported OS cleanly`() {
        assertEquals(
            UnavailabilityReason.UNSUPPORTED_OS,
            AndroidCapabilityMapper.mapCapability(27, BiometricManager.BIOMETRIC_SUCCESS, true, false, false).unavailabilityReason
        )
        assertEquals(
            UnavailabilityReason.NOT_ENROLLED,
            AndroidCapabilityMapper.mapCapability(31, BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED, true, false, true).unavailabilityReason
        )
        val noHw = AndroidCapabilityMapper.mapCapability(31, BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE, false, false, false)
        assertFalse(noHw.isAvailable)
        assertEquals(UnavailabilityReason.NO_HARDWARE, noHw.unavailabilityReason)
        assertEquals(BiometricType.NONE, noHw.biometricType)
        assertEquals(HardwareSecurityLevel.NONE, noHw.supportedSecurityLevel)

        assertEquals(
            UnavailabilityReason.HARDWARE_UNAVAILABLE,
            AndroidCapabilityMapper.mapCapability(31, BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE, true, false, false).unavailabilityReason
        )
        assertEquals(
            UnavailabilityReason.SECURITY_UPDATE_REQUIRED,
            AndroidCapabilityMapper.mapCapability(31, BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED, true, false, false).unavailabilityReason
        )
    }
}
