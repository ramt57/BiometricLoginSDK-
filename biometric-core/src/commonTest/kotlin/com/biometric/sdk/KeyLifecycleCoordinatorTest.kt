package com.biometric.sdk

import com.biometric.sdk.internal.CryptoFormatUtils
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class KeyLifecycleCoordinatorTest {

    @Test
    fun `permanently invalidated key is never silently recreated, hasKey remains true, and revokeKey transitions to KeyNotFound`() =
        runTest {
            val driver = InMemoryFakeDriver()
            val sdk = BankBiometricSdkCoordinator(driver)
            val challenge = ByteArray(32) { 0x42 }
            val prompt = PromptConfig(title = "Confirm Transfer", negativeButtonText = "Cancel")

            val enrolled = sdk.enrollKey("tx-key", challenge)
            assertIs<BiometricResult.Success<EnrollmentArtifact>>(enrolled)
            assertEquals(BiometricResult.Success(true), sdk.hasKey("tx-key"))

            // Simulate OS biometric enrollment change invalidating the hardware key
            driver.invalidateKey("tx-key")

            // Zero auto-heal: signChallenge returns KeyPermanentlyInvalidated
            val signAfterChange = sdk.signChallenge("tx-key", challenge, prompt)
            assertEquals(
                BiometricResult.Failure(BiometricError.KeyPermanentlyInvalidated),
                signAfterChange
            )

            // Key entry still exists in storage -> hasKey = true and overwrite=false fails
            assertEquals(BiometricResult.Success(true), sdk.hasKey("tx-key"))
            assertEquals(
                BiometricResult.Failure(BiometricError.KeyAlreadyExists),
                sdk.enrollKey("tx-key", challenge, EnrollmentConfig(overwriteExisting = false))
            )

            // Explicit revocation removes key cleanly and is idempotent
            assertEquals(BiometricResult.Success(Unit), sdk.revokeKey("tx-key"))
            assertEquals(BiometricResult.Success(Unit), sdk.revokeKey("tx-key"))
            assertEquals(BiometricResult.Success(false), sdk.hasKey("tx-key"))
            assertEquals(
                BiometricResult.Failure(BiometricError.KeyNotFound),
                sdk.signChallenge("tx-key", challenge, prompt)
            )
            assertFalse(driver.activeKeys.containsKey("tx-key"))
            assertTrue(driver.enrollCalls == 1)

            // Explicit overwriteExisting = true recovery succeeds for an existing key
            assertIs<BiometricResult.Success<EnrollmentArtifact>>(
                sdk.enrollKey("tx-key", challenge, EnrollmentConfig(overwriteExisting = false))
            )
            driver.invalidateKey("tx-key")
            assertIs<BiometricResult.Success<EnrollmentArtifact>>(
                sdk.enrollKey("tx-key", challenge, EnrollmentConfig(overwriteExisting = true))
            )
            assertIs<BiometricResult.Success<SignedChallenge>>(
                sdk.signChallenge("tx-key", challenge, prompt)
            )
        }
}

internal class InMemoryFakeDriver : PlatformBiometricDriver {
    val activeKeys = mutableMapOf<String, Boolean>() // alias -> isInvalidated
    var enrollCalls = 0
    var capabilityResult: BiometricCapability = BiometricCapability(
        isAvailable = true,
        biometricType = BiometricType.FINGERPRINT,
        supportedSecurityLevel = HardwareSecurityLevel.STRONGBOX
    )

    fun invalidateKey(alias: String) {
        if (activeKeys.containsKey(alias)) {
            activeKeys[alias] = true
        }
    }

    override suspend fun checkCapability(): BiometricCapability = capabilityResult

    override suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact> {
        if (activeKeys.containsKey(alias) && !config.overwriteExisting) {
            return BiometricResult.Failure(BiometricError.KeyAlreadyExists)
        }
        enrollCalls++
        activeKeys[alias] = false
        val spki = CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(
            ByteArray(65) { idx -> if (idx == 0) 0x04 else 0x2A }
        )
        return BiometricResult.Success(
            EnrollmentArtifact(
                alias = alias,
                publicKeySpkiDer = spki,
                algorithm = KeyAlgorithm.ECDSA_P256_SHA256,
                securityLevel = HardwareSecurityLevel.STRONGBOX,
                attestation = AttestationPayload.None("Fake driver")
            )
        )
    }

    override suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge> {
        val invalidated = activeKeys[alias]
            ?: return BiometricResult.Failure(BiometricError.KeyNotFound)
        if (invalidated) {
            return BiometricResult.Failure(BiometricError.KeyPermanentlyInvalidated)
        }
        val der = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)
        return BiometricResult.Success(SignedChallenge(alias, der, KeyAlgorithm.ECDSA_P256_SHA256))
    }

    override suspend fun hasKey(alias: String): BiometricResult<Boolean> =
        BiometricResult.Success(activeKeys.containsKey(alias))

    override suspend fun revokeKey(alias: String): BiometricResult<Unit> {
        activeKeys.remove(alias)
        return BiometricResult.Success(Unit)
    }
}
