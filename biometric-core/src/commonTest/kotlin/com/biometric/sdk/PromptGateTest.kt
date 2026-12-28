package com.biometric.sdk

import com.biometric.sdk.internal.PromptGate
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.TimeSource

@OptIn(ExperimentalCoroutinesApi::class)
class PromptGateTest {

    @Test
    fun `overlapping call returns PromptAlreadyInProgress immediately under 10 ms and releases gate afterward`() =
        runTest {
            val gate = PromptGate()
            val entered = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()

            val firstCall = async {
                gate.runExclusive {
                    entered.complete(Unit)
                    release.await()
                    BiometricResult.Success("done")
                }
            }

            entered.await()

            val mark = TimeSource.Monotonic.markNow()
            val secondResult = gate.runExclusive {
                BiometricResult.Success("should-not-run")
            }
            val elapsedMs = mark.elapsedNow().inWholeMilliseconds

            val failure = assertIs<BiometricResult.Failure>(secondResult)
            assertEquals(BiometricError.PromptAlreadyInProgress, failure.error)
            assertTrue(elapsedMs < 10, "Expected < 10 ms rejection, took $elapsedMs ms")

            release.complete(Unit)
            assertEquals(BiometricResult.Success("done"), firstCall.await())

            val thirdResult = gate.runExclusive {
                BiometricResult.Success("after-release")
            }
            assertEquals(BiometricResult.Success("after-release"), thirdResult)
        }

    @Test
    fun `gate unlocks even when operation throws an exception`() = runTest {
        val gate = PromptGate()
        try {
            gate.runExclusive<Unit> {
                throw IllegalStateException("boom")
            }
        } catch (_: IllegalStateException) {
            // Expected
        }

        val next = gate.runExclusive { BiometricResult.Success(true) }
        assertEquals(BiometricResult.Success(true), next)
    }
}
