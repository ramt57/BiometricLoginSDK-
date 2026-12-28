package com.biometric.sdk.internal

import com.biometric.sdk.BiometricError
import com.biometric.sdk.BiometricResult
import kotlinx.coroutines.sync.Mutex

/**
 * Non-blocking gate preventing stacked system biometric prompts or concurrent CryptoObject corruption.
 */
internal class PromptGate {
    private val mutex = Mutex()

    suspend inline fun <T> runExclusive(block: () -> BiometricResult<T>): BiometricResult<T> {
        if (!mutex.tryLock()) {
            return BiometricResult.Failure(BiometricError.PromptAlreadyInProgress)
        }
        return try {
            block()
        } finally {
            mutex.unlock()
        }
    }
}
