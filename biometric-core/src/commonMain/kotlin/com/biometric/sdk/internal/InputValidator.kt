package com.biometric.sdk.internal

import com.biometric.sdk.BiometricError
import com.biometric.sdk.PromptConfig

internal object InputValidator {
    private const val MIN_ATTESTATION_CHALLENGE_BYTES = 16
    private val ALIAS_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")

    fun validateAlias(alias: String): BiometricError.InvalidInput? {
        if (alias.isBlank() || !ALIAS_REGEX.matches(alias)) {
            return BiometricError.InvalidInput(
                "Alias must be 1..64 characters matching [A-Za-z0-9._-]."
            )
        }
        return null
    }

    fun validateAttestationChallenge(challenge: ByteArray): BiometricError.InvalidInput? {
        if (challenge.size < MIN_ATTESTATION_CHALLENGE_BYTES) {
            return BiometricError.InvalidInput(
                "Attestation challenge must be at least $MIN_ATTESTATION_CHALLENGE_BYTES bytes."
            )
        }
        return null
    }

    fun validateSigningChallenge(challenge: ByteArray): BiometricError.InvalidInput? {
        if (challenge.isEmpty()) {
            return BiometricError.InvalidInput("Signing challenge must not be empty.")
        }
        return null
    }

    fun validatePrompt(prompt: PromptConfig): BiometricError.InvalidInput? {
        if (prompt.title.isBlank()) {
            return BiometricError.InvalidInput("Prompt title must not be blank.")
        }
        if (prompt.negativeButtonText.isBlank()) {
            return BiometricError.InvalidInput("Prompt negativeButtonText must not be blank.")
        }
        return null
    }
}
