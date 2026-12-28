package com.biometric.sdk

import com.biometric.sdk.internal.zeroize
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs

class BankBiometricSdkCoordinatorTest {

    @Test
    fun `invalid inputs fail fast without calling platform driver`() = runTest {
        val driver = InMemoryFakeDriver()
        val sdk = BankBiometricSdkCoordinator(driver)
        val validPrompt = PromptConfig(title = "Sign", negativeButtonText = "Cancel")

        assertIs<BiometricError.InvalidInput>(
            (sdk.enrollKey("bad alias", ByteArray(16)) as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.enrollKey("ok-alias", ByteArray(15)) as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.signChallenge("", ByteArray(16), validPrompt) as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.signChallenge("ok-alias", ByteArray(0), validPrompt) as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.signChallenge("ok-alias", ByteArray(16), validPrompt.copy(title = " ")) as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.hasKey("bad/alias") as BiometricResult.Failure).error
        )
        assertIs<BiometricError.InvalidInput>(
            (sdk.revokeKey("bad/alias") as BiometricResult.Failure).error
        )
        assertEquals(0, driver.enrollCalls)
    }

    @Test
    fun `coordinator isolates unexpected platform exceptions into PlatformError`() = runTest {
        val throwingDriver = object : PlatformBiometricDriver {
            override suspend fun checkCapability(): BiometricCapability = error("boom")
            override suspend fun enrollKey(
                alias: String,
                attestationChallenge: ByteArray,
                config: EnrollmentConfig
            ): BiometricResult<EnrollmentArtifact> = throw IllegalStateException("keystore crash")

            override suspend fun signChallenge(
                alias: String,
                challenge: ByteArray,
                prompt: PromptConfig
            ): BiometricResult<SignedChallenge> = throw RuntimeException("")

            override suspend fun hasKey(alias: String): BiometricResult<Boolean> =
                throw SecurityException("denied")

            override suspend fun revokeKey(alias: String): BiometricResult<Unit> =
                throw IllegalArgumentException("bad state")
        }

        val sdk = BankBiometricSdkCoordinator(throwingDriver)
        val cap = sdk.checkCapability()
        assertEquals(false, cap.isAvailable)
        assertEquals(UnavailabilityReason.HARDWARE_UNAVAILABLE, cap.unavailabilityReason)

        assertEquals(
            BiometricResult.Failure(BiometricError.PlatformError(-1, "keystore crash")),
            sdk.enrollKey("k1", ByteArray(16))
        )
        assertEquals(
            BiometricResult.Failure(BiometricError.PlatformError(-1, "Unexpected platform error")),
            sdk.signChallenge("k1", byteArrayOf(1), PromptConfig(title = "T", negativeButtonText = "N"))
        )
        assertEquals(
            BiometricResult.Failure(BiometricError.PlatformError(-1, "denied")),
            sdk.hasKey("k1")
        )
        assertEquals(
            BiometricResult.Failure(BiometricError.PlatformError(-1, "bad state")),
            sdk.revokeKey("k1")
        )
    }

    @Test
    fun `overlapping enrollKey and signChallenge return PromptAlreadyInProgress`() = runTest {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val blockingDriver = object : PlatformBiometricDriver by InMemoryFakeDriver() {
            override suspend fun enrollKey(
                alias: String,
                attestationChallenge: ByteArray,
                config: EnrollmentConfig
            ): BiometricResult<EnrollmentArtifact> {
                entered.complete(Unit)
                release.await()
                return InMemoryFakeDriver().enrollKey(alias, attestationChallenge, config)
            }
        }
        val sdk = BankBiometricSdkCoordinator(blockingDriver)

        val enrollJob = async { sdk.enrollKey("k1", ByteArray(16) { 1 }) }
        entered.await()

        val concurrentSign = sdk.signChallenge(
            "k1",
            byteArrayOf(1, 2, 3),
            PromptConfig(title = "Authorize", negativeButtonText = "Cancel")
        )
        assertEquals(BiometricResult.Failure(BiometricError.PromptAlreadyInProgress), concurrentSign)

        release.complete(Unit)
        assertIs<BiometricResult.Success<EnrollmentArtifact>>(enrollJob.await())
    }

    @Test
    fun `zeroize clears temporary sensitive buffers without mutating caller input`() {
        val sensitive = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        sensitive.zeroize()
        assertContentEquals(byteArrayOf(0, 0, 0, 0), sensitive)
    }
}
