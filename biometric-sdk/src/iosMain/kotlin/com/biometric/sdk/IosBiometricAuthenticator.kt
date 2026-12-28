package com.biometric.sdk

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.LocalAuthentication.LAContext
import platform.LocalAuthentication.LAPolicyDeviceOwnerAuthentication
import platform.LocalAuthentication.LAPolicyDeviceOwnerAuthenticationWithBiometrics
import kotlin.coroutines.resume

/**
 * iOS implementation of [BiometricAuthenticator] using LocalAuthentication (LAContext).
 * Note: Full compilation and runtime verification are performed on macOS.
 */
@OptIn(ExperimentalForeignApi::class)
class IosBiometricAuthenticator : BiometricAuthenticator {

    private val cryptoManager = IosCryptoManager()

    override fun checkAvailability(allowDeviceCredential: Boolean): BiometricAvailability {
        val context = LAContext()
        val policy = if (allowDeviceCredential) {
            LAPolicyDeviceOwnerAuthentication
        } else {
            LAPolicyDeviceOwnerAuthenticationWithBiometrics
        }
        val canEvaluate = context.canEvaluatePolicy(policy, error = null)
        return if (canEvaluate) {
            BiometricAvailability.Available()
        } else {
            BiometricAvailability.Unavailable(UnavailableReason.HARDWARE_UNAVAILABLE)
        }
    }

    override suspend fun authenticate(request: BiometricAuthRequest): BiometricAuthResult =
        suspendCancellableCoroutine { continuation ->
            val context = LAContext()
            if (!request.allowDeviceCredential) {
                context.localizedCancelTitle = request.negativeButtonText
            }
            val policy = if (request.allowDeviceCredential) {
                LAPolicyDeviceOwnerAuthentication
            } else {
                LAPolicyDeviceOwnerAuthenticationWithBiometrics
            }
            val reason = request.subtitle ?: request.description ?: request.title

            context.evaluatePolicy(policy, localizedReason = reason) { success, error ->
                if (!continuation.isActive) return@evaluatePolicy
                if (success) {
                    val output = request.cryptoOperation?.let { cryptoManager.executeOperation(it) }
                    continuation.resume(BiometricAuthResult.Success(output))
                } else {
                    val message = error?.localizedDescription ?: "Authentication failed"
                    continuation.resume(BiometricAuthResult.Error(BiometricErrorCode.UNKNOWN, message))
                }
            }

            continuation.invokeOnCancellation {
                context.invalidate()
            }
        }
}
