package com.biometric.sdk

import com.biometric.sdk.internal.InputValidator
import com.biometric.sdk.internal.PromptGate
import com.biometric.sdk.internal.zeroize
import kotlinx.coroutines.CancellationException

internal interface PlatformBiometricDriver {
    suspend fun checkCapability(): BiometricCapability

    suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact>

    suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge>

    suspend fun hasKey(alias: String): BiometricResult<Boolean>

    suspend fun revokeKey(alias: String): BiometricResult<Unit>
}

/**
 * Shared commonMain orchestrator enforcing input validation, prompt deduplication,
 * buffer hygiene, and safe platform error isolation.
 */
internal class BankBiometricSdkCoordinator(
    private val driver: PlatformBiometricDriver,
    private val promptGate: PromptGate = PromptGate()
) : BankBiometricSdk {

    override suspend fun checkCapability(): BiometricCapability =
        try {
            driver.checkCapability()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            BiometricCapability(
                isAvailable = false,
                biometricType = BiometricType.NONE,
                supportedSecurityLevel = HardwareSecurityLevel.NONE,
                unavailabilityReason = UnavailabilityReason.HARDWARE_UNAVAILABLE
            )
        }

    override suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact> {
        InputValidator.validateAlias(alias)?.let { return BiometricResult.Failure(it) }
        InputValidator.validateAttestationChallenge(attestationChallenge)?.let {
            return BiometricResult.Failure(it)
        }

        val challengeCopy = attestationChallenge.copyOf()
        return try {
            promptGate.runExclusive {
                runSafe { driver.enrollKey(alias, challengeCopy, config) }
            }
        } finally {
            challengeCopy.zeroize()
        }
    }

    override suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge> {
        InputValidator.validateAlias(alias)?.let { return BiometricResult.Failure(it) }
        InputValidator.validateSigningChallenge(challenge)?.let { return BiometricResult.Failure(it) }
        InputValidator.validatePrompt(prompt)?.let { return BiometricResult.Failure(it) }

        val challengeCopy = challenge.copyOf()
        return try {
            promptGate.runExclusive {
                runSafe { driver.signChallenge(alias, challengeCopy, prompt) }
            }
        } finally {
            challengeCopy.zeroize()
        }
    }

    override suspend fun hasKey(alias: String): BiometricResult<Boolean> {
        InputValidator.validateAlias(alias)?.let { return BiometricResult.Failure(it) }
        return runSafe { driver.hasKey(alias) }
    }

    override suspend fun revokeKey(alias: String): BiometricResult<Unit> {
        InputValidator.validateAlias(alias)?.let { return BiometricResult.Failure(it) }
        return runSafe { driver.revokeKey(alias) }
    }

    private suspend inline fun <T> runSafe(block: () -> BiometricResult<T>): BiometricResult<T> =
        try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            BiometricResult.Failure(
                BiometricError.PlatformError(
                    code = -1,
                    message = t.message?.takeIf { it.isNotBlank() } ?: "Unexpected platform error"
                )
            )
        }
}
