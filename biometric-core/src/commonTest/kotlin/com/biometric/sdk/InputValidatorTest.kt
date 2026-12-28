package com.biometric.sdk

import com.biometric.sdk.internal.InputValidator
import kotlin.test.Test
import kotlin.test.assertIs
import kotlin.test.assertNull

class InputValidatorTest {

    @Test
    fun `validateAlias accepts valid aliases up to 64 chars`() {
        assertNull(InputValidator.validateAlias("a"))
        assertNull(InputValidator.validateAlias("bank_tx-key.v1"))
        assertNull(InputValidator.validateAlias("A".repeat(64)))
    }

    @Test
    fun `validateAlias rejects blank, over-length, and invalid character aliases`() {
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias(""))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias("   "))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias("A".repeat(65)))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias("bad alias"))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias("bad/alias"))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAlias("bad@alias"))
    }

    @Test
    fun `validateAttestationChallenge requires at least 16 bytes`() {
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAttestationChallenge(ByteArray(0)))
        assertIs<BiometricError.InvalidInput>(InputValidator.validateAttestationChallenge(ByteArray(15)))
        assertNull(InputValidator.validateAttestationChallenge(ByteArray(16)))
        assertNull(InputValidator.validateAttestationChallenge(ByteArray(32)))
    }

    @Test
    fun `validateSigningChallenge rejects empty challenge`() {
        assertIs<BiometricError.InvalidInput>(InputValidator.validateSigningChallenge(ByteArray(0)))
        assertNull(InputValidator.validateSigningChallenge(byteArrayOf(0x01)))
    }

    @Test
    fun `validatePrompt requires non-blank title and negativeButtonText`() {
        assertIs<BiometricError.InvalidInput>(
            InputValidator.validatePrompt(PromptConfig(title = " ", negativeButtonText = "Cancel"))
        )
        assertIs<BiometricError.InvalidInput>(
            InputValidator.validatePrompt(PromptConfig(title = "Approve", negativeButtonText = ""))
        )
        assertNull(
            InputValidator.validatePrompt(PromptConfig(title = "Approve Transfer", negativeButtonText = "Use MPIN"))
        )
    }
}
