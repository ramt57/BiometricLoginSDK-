package com.biometric.sample

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.biometric.sdk.BankBiometricSdk
import com.biometric.sdk.BiometricError
import com.biometric.sdk.BiometricResult
import com.biometric.sdk.EnrollmentConfig
import com.biometric.sdk.PromptConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

data class SampleUiState(
    val serverUrl: String,
    val userId: String = "demo-bank-user",
    val alias: String = "bank-tx-key-v1",
    val requireStrongBox: Boolean = false,
    val overwriteExisting: Boolean = false,
    val requestAttestation: Boolean = true,
    val confirmationRequired: Boolean = true,
    val isBusy: Boolean = false,
    val hasCachedReplayPayload: Boolean = false,
    val logs: List<String> = emptyList()
)

class SampleViewModel(
    private val sdk: BankBiometricSdk,
    private val platformName: String,
    defaultServerUrl: String,
    private val verifierClient: VerifierClient = VerifierClient(),
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
) {
    var uiState by mutableStateOf(SampleUiState(serverUrl = defaultServerUrl))
        private set

    private var lastVerifyRequest: VerifyRequestDto? = null

    fun updateServerUrl(url: String) {
        uiState = uiState.copy(serverUrl = url)
    }

    fun updateUserId(userId: String) {
        uiState = uiState.copy(userId = userId)
    }

    fun updateAlias(alias: String) {
        uiState = uiState.copy(alias = alias)
    }

    fun updateRequireStrongBox(value: Boolean) {
        uiState = uiState.copy(requireStrongBox = value)
    }

    fun updateOverwriteExisting(value: Boolean) {
        uiState = uiState.copy(overwriteExisting = value)
    }

    fun updateRequestAttestation(value: Boolean) {
        uiState = uiState.copy(requestAttestation = value)
    }

    fun updateConfirmationRequired(value: Boolean) {
        uiState = uiState.copy(confirmationRequired = value)
    }

    fun clearLogs() {
        uiState = uiState.copy(logs = emptyList())
    }

    fun checkCapability() = launchAction("Check Capability") {
        val cap = sdk.checkCapability()
        appendLog(
            "Capability -> available=${cap.isAvailable}, type=${cap.biometricType}, " +
                "security=${cap.supportedSecurityLevel}, reason=${cap.unavailabilityReason ?: "none"}"
        )
    }

    fun enrollHardwareKey() = launchAction("Enroll Hardware Key") {
        val state = uiState
        val challenge = verifierClient.fetchChallenge(state.serverUrl, state.userId)
        val rawNonce = VerifierClient.decodeNonceBase64Url(challenge.nonceBase64)
        appendLog("Challenge fetched (${rawNonce.size} raw bytes, TTL ok)")

        val config = EnrollmentConfig(
            requireStrongBox = state.requireStrongBox,
            overwriteExisting = state.overwriteExisting,
            requestAttestation = state.requestAttestation
        )

        when (val result = sdk.enrollKey(state.alias, rawNonce, config)) {
            is BiometricResult.Failure -> {
                appendLog("SDK enrollKey failed -> ${formatError(result.error)}")
            }
            is BiometricResult.Success -> {
                val artifact = result.value
                appendLog("SDK enrolled -> ${artifact}")
                val serverRes = verifierClient.enroll(
                    baseUrl = state.serverUrl,
                    userId = state.userId,
                    challengeId = challenge.challengeId,
                    platformName = platformName,
                    artifact = artifact
                )
                appendLog(
                    "Verifier /enroll -> enrolled=${serverRes.enrolled}, " +
                        "status=${serverRes.attestationStatus}, level=${serverRes.securityLevel}, " +
                        "summary=${serverRes.summary}"
                )
            }
        }
    }

    fun signAndVerifyTransfer() = launchAction("Sign & Verify Transfer") {
        val state = uiState
        val challenge = verifierClient.fetchChallenge(state.serverUrl, state.userId)
        val rawNonce = VerifierClient.decodeNonceBase64Url(challenge.nonceBase64)
        appendLog("Transfer challenge fetched (${rawNonce.size} raw bytes)")

        val prompt = PromptConfig(
            title = "Authorize Bank Transfer",
            subtitle = "Confirm hardware signature",
            description = "Verify biometrics to sign this single-use transfer challenge.",
            negativeButtonText = "Use MPIN",
            confirmationRequired = state.confirmationRequired
        )

        when (val result = sdk.signChallenge(state.alias, rawNonce, prompt)) {
            is BiometricResult.Failure -> {
                appendLog("SDK signChallenge failed -> ${formatError(result.error)}")
            }
            is BiometricResult.Success -> {
                val signed = result.value
                appendLog("SDK signed -> $signed")
                val verifyReq = VerifyRequestDto(
                    userId = state.userId,
                    alias = state.alias,
                    challengeId = challenge.challengeId,
                    signatureDerBase64 = VerifierClient.encodeSignatureBase64(signed.signatureDer)
                )
                lastVerifyRequest = verifyReq
                uiState = uiState.copy(hasCachedReplayPayload = true)

                val verifyRes = verifierClient.verify(state.serverUrl, verifyReq)
                appendLog("Verifier /verify -> verified=${verifyRes.verified}, reason=${verifyRes.reason}")
            }
        }
    }

    fun runReplayAttackTest() = launchAction("Replay Attack Test") {
        val cached = lastVerifyRequest
        if (cached == null) {
            appendLog("Replay test skipped: run Sign & Verify Transfer first")
            return@launchAction
        }
        val res = verifierClient.verify(uiState.serverUrl, cached)
        if (!res.verified) {
            appendLog("Replay Attack REJECTED as expected -> ${res.reason}")
        } else {
            appendLog("ERROR: Replay Attack unexpectedly succeeded!")
        }
    }

    fun revokeKey() = launchAction("Revoke Key") {
        val alias = uiState.alias
        when (val revokeRes = sdk.revokeKey(alias)) {
            is BiometricResult.Failure -> {
                appendLog("revokeKey failed -> ${formatError(revokeRes.error)}")
                return@launchAction
            }
            is BiometricResult.Success -> {
                appendLog("revokeKey succeeded for alias=$alias")
            }
        }

        val hasKeyRes = sdk.hasKey(alias)
        appendLog("hasKey after revoke -> $hasKeyRes")

        val probePrompt = PromptConfig(
            title = "Verify Key Revoked",
            negativeButtonText = "Cancel"
        )
        val signRes = sdk.signChallenge(alias, ByteArray(32) { 0x01 }, probePrompt)
        if (signRes is BiometricResult.Failure && signRes.error == BiometricError.KeyNotFound) {
            appendLog("Post-revoke signChallenge confirmed KeyNotFound")
        } else {
            appendLog("Post-revoke signChallenge unexpected outcome -> $signRes")
        }
    }

    private fun launchAction(label: String, block: suspend () -> Unit) {
        if (uiState.isBusy) {
            appendLog("$label blocked: UI action already running")
            return
        }
        scope.launch {
            uiState = uiState.copy(isBusy = true)
            try {
                block()
            } catch (t: Throwable) {
                appendLog("$label failed -> ${t::class.simpleName}: ${t.message ?: "error"}")
            } finally {
                uiState = uiState.copy(isBusy = false)
            }
        }
    }

    private fun formatError(error: BiometricError): String = when (error) {
        is BiometricError.BiometricLockout -> "BiometricLockout(isPermanent=${error.isPermanent})"
        is BiometricError.InvalidInput -> "InvalidInput(${error.reason})"
        is BiometricError.PlatformError -> "PlatformError(code=${error.code}, message=${error.message})"
        else -> error.toString()
    }

    private fun appendLog(entry: String) {
        uiState = uiState.copy(logs = listOf(entry) + uiState.logs)
    }
}
