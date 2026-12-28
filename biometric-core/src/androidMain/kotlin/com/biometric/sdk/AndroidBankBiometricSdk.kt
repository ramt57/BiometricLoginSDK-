package com.biometric.sdk

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.biometric.sdk.internal.CryptoFormatUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume

/**
 * Android implementation of [BankBiometricSdk] backed by AndroidKeyStore (StrongBox/TEE)
 * and Class 3 [BiometricPrompt] with per-use [BiometricPrompt.CryptoObject] binding.
 */
class AndroidBankBiometricSdk(
    context: Context,
    private val activityProvider: FragmentActivityProvider,
    private val keyNamespace: String = "com.biometric.sdk"
) : BankBiometricSdk {

    private val delegate: BankBiometricSdk = BankBiometricSdkCoordinator(
        driver = AndroidPlatformBiometricDriver(
            appContext = context.applicationContext,
            activityProvider = activityProvider,
            keyNamespace = keyNamespace
        )
    )

    override suspend fun checkCapability(): BiometricCapability = delegate.checkCapability()

    override suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact> =
        delegate.enrollKey(alias, attestationChallenge, config)

    override suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge> =
        delegate.signChallenge(alias, challenge, prompt)

    override suspend fun hasKey(alias: String): BiometricResult<Boolean> =
        delegate.hasKey(alias)

    override suspend fun revokeKey(alias: String): BiometricResult<Unit> =
        delegate.revokeKey(alias)
}

private class AndroidPlatformBiometricDriver(
    private val appContext: Context,
    private val activityProvider: FragmentActivityProvider,
    private val keyNamespace: String
) : PlatformBiometricDriver {

    private fun keystoreAlias(alias: String): String = "$keyNamespace.key.$alias"

    override suspend fun checkCapability(): BiometricCapability {
        val pm = appContext.packageManager
        val biometricManager = BiometricManager.from(appContext)
        val canAuth = biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        val hasFingerprint = pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
        val hasFace = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            pm.hasSystemFeature(PackageManager.FEATURE_FACE)
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        return AndroidCapabilityMapper.mapCapability(
            sdkInt = Build.VERSION.SDK_INT,
            canAuthenticateResult = canAuth,
            hasFingerprintFeature = hasFingerprint,
            hasFaceFeature = hasFace,
            hasStrongBoxFeature = hasStrongBox
        )
    }

    override suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact> = withContext(Dispatchers.IO) {
        val capability = checkCapability()
        if (!capability.isAvailable) {
            return@withContext BiometricResult.Failure(
                when (capability.unavailabilityReason) {
                    UnavailabilityReason.NOT_ENROLLED -> BiometricError.NotEnrolled
                    else -> BiometricError.HardwareUnavailable
                }
            )
        }

        val ksAlias = keystoreAlias(alias)
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(ksAlias) && !config.overwriteExisting) {
            return@withContext BiometricResult.Failure(BiometricError.KeyAlreadyExists)
        }

        var achievedLevel = HardwareSecurityLevel.STRONGBOX
        try {
            generateEcKeyPair(ksAlias, attestationChallenge, config.requestAttestation, useStrongBox = true)
        } catch (t: Throwable) {
            if (!isStrongBoxUnavailable(t)) {
                return@withContext BiometricResult.Failure(AndroidErrorMapper.mapException(t))
            }
            if (config.requireStrongBox) {
                return@withContext BiometricResult.Failure(BiometricError.StrongBoxUnavailable)
            }
            achievedLevel = HardwareSecurityLevel.TEE
            try {
                generateEcKeyPair(ksAlias, attestationChallenge, config.requestAttestation, useStrongBox = false)
            } catch (fallbackError: Throwable) {
                return@withContext BiometricResult.Failure(AndroidErrorMapper.mapException(fallbackError))
            }
        }

        val chain = keyStore.getCertificateChain(ksAlias)
        if (chain.isNullOrEmpty()) {
            return@withContext BiometricResult.Failure(
                BiometricError.PlatformError(-1, "Generated AndroidKeyStore entry missing certificate chain")
            )
        }

        val spkiDer = chain[0].publicKey.encoded
        if (!CryptoFormatUtils.isValidP256SpkiDer(spkiDer)) {
            return@withContext BiometricResult.Failure(
                BiometricError.PlatformError(-1, "Exported public key does not match P-256 X.509 SPKI DER format")
            )
        }

        val attestation = if (config.requestAttestation) {
            AttestationPayload.AndroidKeyAttestation(chain.map { it.encoded })
        } else {
            AttestationPayload.None("Attestation disabled by EnrollmentConfig")
        }

        BiometricResult.Success(
            EnrollmentArtifact(
                alias = alias,
                publicKeySpkiDer = spkiDer,
                algorithm = KeyAlgorithm.ECDSA_P256_SHA256,
                securityLevel = achievedLevel,
                attestation = attestation
            )
        )
    }

    override suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge> {
        val ksAlias = keystoreAlias(alias)
        val initializedSignature = withContext(Dispatchers.IO) {
            val keyStore = loadKeyStore()
            if (!keyStore.containsAlias(ksAlias)) {
                return@withContext BiometricResult.Failure(BiometricError.KeyNotFound)
            }
            val privateKey = keyStore.getKey(ksAlias, null) as? PrivateKey
                ?: return@withContext BiometricResult.Failure(BiometricError.KeyNotFound)

            try {
                val signature = Signature.getInstance("SHA256withECDSA")
                signature.initSign(privateKey)
                BiometricResult.Success(signature)
            } catch (e: KeyPermanentlyInvalidatedException) {
                // Zero silent key recreation: surface KeyPermanentlyInvalidated explicitly.
                BiometricResult.Failure(BiometricError.KeyPermanentlyInvalidated)
            } catch (t: Throwable) {
                BiometricResult.Failure(AndroidErrorMapper.mapException(t))
            }
        }

        val signature = when (initializedSignature) {
            is BiometricResult.Failure -> return initializedSignature
            is BiometricResult.Success -> initializedSignature.value
        }

        val activity = activityProvider.currentActivity()
            ?: return BiometricResult.Failure(
                BiometricError.HardwareUnavailable
            )

        return withContext(Dispatchers.Main.immediate) {
            if (activity.isFinishing || activity.isDestroyed) {
                return@withContext BiometricResult.Failure(BiometricError.HardwareUnavailable)
            }

            suspendCancellableCoroutine<BiometricResult<SignedChallenge>> { continuation ->
                val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(prompt.title)
                    .setNegativeButtonText(prompt.negativeButtonText)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(prompt.confirmationRequired)

                prompt.subtitle?.let { promptInfoBuilder.setSubtitle(it) }
                prompt.description?.let { promptInfoBuilder.setDescription(it) }

                val promptInfo = promptInfoBuilder.build()
                val executor = ContextCompat.getMainExecutor(activity)

                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (!continuation.isActive) return
                        val authedSignature = result.cryptoObject?.signature
                        if (authedSignature == null) {
                            continuation.resume(
                                BiometricResult.Failure(
                                    BiometricError.PlatformError(-1, "Authenticated CryptoObject signature missing")
                                )
                            )
                            return
                        }
                        try {
                            authedSignature.update(challenge)
                            val derSignature = authedSignature.sign()
                            if (!CryptoFormatUtils.isValidEcdsaDerSignature(derSignature)) {
                                continuation.resume(
                                    BiometricResult.Failure(
                                        BiometricError.PlatformError(-1, "Invalid ECDSA ASN.1 DER signature output")
                                    )
                                )
                                return
                            }
                            continuation.resume(
                                BiometricResult.Success(
                                    SignedChallenge(
                                        alias = alias,
                                        signatureDer = derSignature,
                                        algorithm = KeyAlgorithm.ECDSA_P256_SHA256
                                    )
                                )
                            )
                        } catch (t: Throwable) {
                            continuation.resume(
                                BiometricResult.Failure(AndroidErrorMapper.mapException(t))
                            )
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (!continuation.isActive) return
                        continuation.resume(
                            BiometricResult.Failure(AndroidErrorMapper.mapPromptError(errorCode, errString))
                        )
                    }
                }

                val biometricPrompt = BiometricPrompt(activity, executor, callback)
                continuation.invokeOnCancellation {
                    biometricPrompt.cancelAuthentication()
                }
                biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
            }
        }
    }

    override suspend fun hasKey(alias: String): BiometricResult<Boolean> = withContext(Dispatchers.IO) {
        val keyStore = loadKeyStore()
        BiometricResult.Success(keyStore.containsAlias(keystoreAlias(alias)))
    }

    override suspend fun revokeKey(alias: String): BiometricResult<Unit> = withContext(Dispatchers.IO) {
        val ksAlias = keystoreAlias(alias)
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(ksAlias)) {
            keyStore.deleteEntry(ksAlias)
        }
        BiometricResult.Success(Unit)
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generateEcKeyPair(
        ksAlias: String,
        attestationChallenge: ByteArray,
        requestAttestation: Boolean,
        useStrongBox: Boolean
    ) {
        val builder = KeyGenParameterSpec.Builder(ksAlias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (requestAttestation) {
            builder.setAttestationChallenge(attestationChallenge)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    private fun isStrongBoxUnavailable(throwable: Throwable): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
        var current: Throwable? = throwable
        while (current != null) {
            if (current is StrongBoxUnavailableException) return true
            if (current is ProviderException && current.message?.contains("StrongBox", ignoreCase = true) == true) {
                return true
            }
            current = current.cause
        }
        return false
    }
}
