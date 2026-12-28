package com.biometric.sdk

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Android implementation of [BiometricAuthenticator] using AndroidX BiometricPrompt.
 */
class AndroidBiometricAuthenticator(
    private val activity: FragmentActivity
) : BiometricAuthenticator {

    private val cryptoManager = AndroidCryptoManager()

    override fun checkAvailability(allowDeviceCredential: Boolean): BiometricAvailability {
        val authenticators = if (allowDeviceCredential) {
            BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        } else {
            BIOMETRIC_STRONG
        }
        return when (BiometricManager.from(activity).canAuthenticate(authenticators)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.Available()
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                BiometricAvailability.Unavailable(UnavailableReason.NO_HARDWARE)
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                BiometricAvailability.Unavailable(UnavailableReason.HARDWARE_UNAVAILABLE)
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                BiometricAvailability.Unavailable(UnavailableReason.NONE_ENROLLED)
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                BiometricAvailability.Unavailable(UnavailableReason.SECURITY_UPDATE_REQUIRED)
            else -> BiometricAvailability.Unavailable(UnavailableReason.UNKNOWN)
        }
    }

    override suspend fun authenticate(request: BiometricAuthRequest): BiometricAuthResult =
        suspendCancellableCoroutine { continuation ->
            val executor = ContextCompat.getMainExecutor(activity)
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!continuation.isActive) return
                    val op = request.cryptoOperation
                    if (op == null) {
                        continuation.resume(BiometricAuthResult.Success())
                        return
                    }
                    try {
                        val output = cryptoManager.executeOperation(op, result.cryptoObject)
                        continuation.resume(BiometricAuthResult.Success(output))
                    } catch (e: Exception) {
                        continuation.resume(
                            BiometricAuthResult.Error(
                                BiometricErrorCode.CRYPTO_ERROR,
                                e.message ?: "Cryptographic operation failed"
                            )
                        )
                    }
                }

                override fun onAuthenticationFailed() {
                    // BiometricPrompt handles retries; do not resume yet.
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!continuation.isActive) return
                    continuation.resume(mapError(errorCode, errString.toString()))
                }
            }

            val prompt = BiometricPrompt(activity, executor, callback)
            val promptInfo = buildPromptInfo(request)

            val cryptoObject = try {
                request.cryptoOperation?.let { cryptoManager.createCryptoObject(it) }
            } catch (e: Exception) {
                if (continuation.isActive) {
                    continuation.resume(
                        BiometricAuthResult.Error(
                            BiometricErrorCode.CRYPTO_ERROR,
                            e.message ?: "Failed to initialize cryptographic operation"
                        )
                    )
                }
                return@suspendCancellableCoroutine
            }

            if (cryptoObject != null) {
                prompt.authenticate(promptInfo, cryptoObject)
            } else {
                prompt.authenticate(promptInfo)
            }

            continuation.invokeOnCancellation {
                prompt.cancelAuthentication()
            }
        }

    private fun buildPromptInfo(request: BiometricAuthRequest): BiometricPrompt.PromptInfo {
        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(request.title)
            .apply {
                request.subtitle?.let { setSubtitle(it) }
                request.description?.let { setDescription(it) }
                if (request.allowDeviceCredential) {
                    setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
                } else {
                    setAllowedAuthenticators(BIOMETRIC_STRONG)
                    setNegativeButtonText(request.negativeButtonText)
                }
            }
        return builder.build()
    }

    internal companion object {
        fun mapError(errorCode: Int, message: String): BiometricAuthResult {
            return when (errorCode) {
                BiometricPrompt.ERROR_USER_CANCELED,
                BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                BiometricPrompt.ERROR_CANCELED -> BiometricAuthResult.Cancelled
                BiometricPrompt.ERROR_LOCKOUT ->
                    BiometricAuthResult.Error(BiometricErrorCode.LOCKOUT, message)
                BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                    BiometricAuthResult.Error(BiometricErrorCode.LOCKOUT_PERMANENT, message)
                BiometricPrompt.ERROR_HW_NOT_PRESENT ->
                    BiometricAuthResult.Error(BiometricErrorCode.NO_HARDWARE, message)
                BiometricPrompt.ERROR_NO_BIOMETRICS ->
                    BiometricAuthResult.Error(BiometricErrorCode.NONE_ENROLLED, message)
                else -> BiometricAuthResult.Error(BiometricErrorCode.UNKNOWN, message)
            }
        }
    }
}
