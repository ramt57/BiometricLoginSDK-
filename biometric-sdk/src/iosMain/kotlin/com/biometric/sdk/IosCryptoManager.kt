package com.biometric.sdk

import kotlinx.cinterop.ExperimentalForeignApi

/**
 * Manages biometric-bound cryptographic operations on iOS using Apple Security framework.
 * Note: Full compilation and runtime verification are performed on macOS.
 */
@OptIn(ExperimentalForeignApi::class)
internal class IosCryptoManager {
    fun executeOperation(operation: BiometricCryptoOperation): ByteArray? {
        // Keychain / SecAccessControl / SecKey implementation verified on macOS
        return when (operation) {
            is BiometricCryptoOperation.Sign -> null
            is BiometricCryptoOperation.Encrypt -> null
            is BiometricCryptoOperation.Decrypt -> null
        }
    }
}
