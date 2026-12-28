package com.biometric.sdk

import com.biometric.sdk.internal.CryptoFormatUtils
import com.biometric.sdk.internal.zeroize
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.CoreCrypto.CC_SHA256
import platform.CoreCrypto.CC_SHA256_DIGEST_LENGTH
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFErrorGetCode
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFNumberCreate
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanFalse
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFNumberIntType
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.DeviceCheck.DCAppAttestService
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSProcessInfo
import platform.Foundation.NSString
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.create
import platform.Foundation.dataUsingEncoding
import platform.LocalAuthentication.LABiometryTypeFaceID
import platform.LocalAuthentication.LABiometryTypeTouchID
import platform.LocalAuthentication.LAContext
import platform.LocalAuthentication.LAErrorBiometryLockout
import platform.LocalAuthentication.LAErrorBiometryNotAvailable
import platform.LocalAuthentication.LAErrorBiometryNotEnrolled
import platform.LocalAuthentication.LAErrorPasscodeNotSet
import platform.LocalAuthentication.LAPolicyDeviceOwnerAuthenticationWithBiometrics
import platform.Security.SecAccessControlCreateWithFlags
import platform.Security.SecAccessControlRef
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.SecKeyCopyExternalRepresentation
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateRandomKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyRef
import platform.Security.errSecInteractionNotAllowed
import platform.Security.errSecSuccess
import platform.Security.kSecAccessControlBiometryCurrentSet
import platform.Security.kSecAccessControlPrivateKeyUsage
import platform.Security.kSecAttrAccessControl
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccessibleWhenUnlockedThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrApplicationTag
import platform.Security.kSecAttrIsPermanent
import platform.Security.kSecAttrKeyClass
import platform.Security.kSecAttrKeyClassPrivate
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecAttrService
import platform.Security.kSecAttrTokenID
import platform.Security.kSecAttrTokenIDSecureEnclave
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecClassKey
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA256
import platform.Security.kSecPrivateKeyAttrs
import platform.Security.kSecReturnAttributes
import platform.Security.kSecReturnData
import platform.Security.kSecReturnRef
import platform.Security.kSecUseAuthenticationContext
import platform.Security.kSecValueData
import platform.posix.memcpy
import kotlin.coroutines.resume

/**
 * iOS implementation of [BankBiometricSdk] backed by Apple Secure Enclave, Keychain,
 * LocalAuthentication (with passcode fallback disabled), and DCAppAttestService.
 */
class IosBankBiometricSdk(
    private val keyNamespace: String = "com.biometric.sdk"
) : BankBiometricSdk {

    private val delegate: BankBiometricSdk = BankBiometricSdkCoordinator(
        driver = IosPlatformBiometricDriver(keyNamespace = keyNamespace)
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

@OptIn(ExperimentalForeignApi::class)
private class IosPlatformBiometricDriver(
    private val keyNamespace: String
) : PlatformBiometricDriver {

    private fun tagData(alias: String): NSData {
        val tagString = "$keyNamespace.key.$alias" as NSString
        return tagString.dataUsingEncoding(NSUTF8StringEncoding)!!
    }

    private fun domainService(): String = "$keyNamespace.domain"

    private fun isSimulator(): Boolean =
        NSProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != null

    override suspend fun checkCapability(): BiometricCapability = memScoped {
        val context = LAContext()
        val errorVar = alloc<kotlinx.cinterop.ObjCObjectVar<NSError?>>()
        val canEvaluate = context.canEvaluatePolicy(
            LAPolicyDeviceOwnerAuthenticationWithBiometrics,
            error = errorVar.ptr
        )

        val biometricType = when (context.biometryType) {
            LABiometryTypeFaceID -> BiometricType.FACE
            LABiometryTypeTouchID -> BiometricType.FINGERPRINT
            else -> BiometricType.NONE
        }

        val simulator = isSimulator()
        if (!canEvaluate) {
            val errCode = errorVar.value?.code
            val reason = when (errCode) {
                LAErrorBiometryNotEnrolled,
                LAErrorPasscodeNotSet -> UnavailabilityReason.NOT_ENROLLED
                LAErrorBiometryNotAvailable -> UnavailabilityReason.NO_HARDWARE
                LAErrorBiometryLockout -> UnavailabilityReason.HARDWARE_UNAVAILABLE
                else -> UnavailabilityReason.HARDWARE_UNAVAILABLE
            }
            return BiometricCapability(
                isAvailable = false,
                biometricType = if (reason == UnavailabilityReason.NO_HARDWARE) BiometricType.NONE else biometricType,
                supportedSecurityLevel = if (simulator || reason == UnavailabilityReason.NO_HARDWARE) {
                    HardwareSecurityLevel.NONE
                } else {
                    HardwareSecurityLevel.SECURE_ENCLAVE
                },
                unavailabilityReason = reason
            )
        }

        if (simulator) {
            return BiometricCapability(
                isAvailable = false,
                biometricType = biometricType,
                supportedSecurityLevel = HardwareSecurityLevel.NONE,
                unavailabilityReason = UnavailabilityReason.NO_HARDWARE
            )
        }

        BiometricCapability(
            isAvailable = true,
            biometricType = biometricType,
            supportedSecurityLevel = HardwareSecurityLevel.SECURE_ENCLAVE,
            unavailabilityReason = null
        )
    }

    override suspend fun enrollKey(
        alias: String,
        attestationChallenge: ByteArray,
        config: EnrollmentConfig
    ): BiometricResult<EnrollmentArtifact> {
        val capability = checkCapability()
        if (!capability.isAvailable) {
            return BiometricResult.Failure(
                when (capability.unavailabilityReason) {
                    UnavailabilityReason.NOT_ENROLLED -> BiometricError.NotEnrolled
                    else -> BiometricError.HardwareUnavailable
                }
            )
        }

        val exists = queryKeyExists(alias)
        if (exists && !config.overwriteExisting) {
            return BiometricResult.Failure(BiometricError.KeyAlreadyExists)
        }
        if (exists && config.overwriteExisting) {
            deleteKeyInternal(alias)
        }

        // Capture current biometry domain state to deterministically detect future enrollment changes.
        val enrollmentContext = LAContext()
        enrollmentContext.canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics, error = null)
        val initialDomainState = enrollmentContext.evaluatedPolicyDomainState

        val spkiResult = withCoreFoundationScope {
            memScoped {
                val accessError = alloc<CFErrorRefVar>()
                val accessControl: SecAccessControlRef = track(
                    SecAccessControlCreateWithFlags(
                        kCFAllocatorDefault,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                        kSecAccessControlBiometryCurrentSet or kSecAccessControlPrivateKeyUsage,
                        accessError.ptr
                    )
                ) ?: run {
                    val code = accessError.value?.let { track(it); CFErrorGetCode(it).toInt() } ?: -1
                    return@withCoreFoundationScope BiometricResult.Failure(
                        BiometricError.PlatformError(
                            code = code,
                            message = "Failed to create SecAccessControl"
                        )
                    )
                }

                val privateAttrs = track(
                    CFDictionaryCreateMutable(
                        kCFAllocatorDefault,
                        3,
                        kCFTypeDictionaryKeyCallBacks.ptr,
                        kCFTypeDictionaryValueCallBacks.ptr
                    )
                )!!
                CFDictionarySetValue(privateAttrs, kSecAttrIsPermanent, kCFBooleanTrue)
                CFDictionarySetValue(privateAttrs, kSecAttrApplicationTag, retainBridged(tagData(alias)))
                CFDictionarySetValue(privateAttrs, kSecAttrAccessControl, accessControl)

                val keySizeVar = alloc<kotlinx.cinterop.IntVar>().apply { value = 256 }
                val keySizeNum = track(CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, keySizeVar.ptr))!!

                val keyParams = track(
                    CFDictionaryCreateMutable(
                        kCFAllocatorDefault,
                        4,
                        kCFTypeDictionaryKeyCallBacks.ptr,
                        kCFTypeDictionaryValueCallBacks.ptr
                    )
                )!!
                CFDictionarySetValue(keyParams, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
                CFDictionarySetValue(keyParams, kSecAttrKeySizeInBits, keySizeNum)
                CFDictionarySetValue(keyParams, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave)
                CFDictionarySetValue(keyParams, kSecPrivateKeyAttrs, privateAttrs)

                val keyGenError = alloc<CFErrorRefVar>()
                val privateKey: SecKeyRef = track(
                    SecKeyCreateRandomKey(keyParams, keyGenError.ptr)
                ) ?: run {
                    val code = keyGenError.value?.let { track(it); CFErrorGetCode(it).toInt() } ?: -1
                    return@withCoreFoundationScope BiometricResult.Failure(
                        BiometricError.PlatformError(
                            code = code,
                            message = "Failed to generate Secure Enclave P-256 key"
                        )
                    )
                }

                val publicKey: SecKeyRef = track(SecKeyCopyPublicKey(privateKey))
                    ?: return@withCoreFoundationScope BiometricResult.Failure(
                        BiometricError.PlatformError(-1, "Failed to derive Secure Enclave public key")
                    )

                val exportError = alloc<CFErrorRefVar>()
                val externalData: CFDataRef = track(
                    SecKeyCopyExternalRepresentation(publicKey, exportError.ptr)
                ) ?: run {
                    val code = exportError.value?.let { track(it); CFErrorGetCode(it).toInt() } ?: -1
                    return@withCoreFoundationScope BiometricResult.Failure(
                        BiometricError.PlatformError(
                            code = code,
                            message = "Failed to export ANSI X9.63 public key"
                        )
                    )
                }

                val rawPoint = cfDataToByteArray(externalData)
                val spkiDer = CryptoFormatUtils.wrapP256PublicKeyToSpkiDer(rawPoint)
                BiometricResult.Success(spkiDer)
            }
        }

        val spkiDer = when (spkiResult) {
            is BiometricResult.Failure -> return spkiResult
            is BiometricResult.Success -> spkiResult.value
        }

        if (initialDomainState != null) {
            storeDomainState(alias, initialDomainState)
        }

        val attestation = if (!config.requestAttestation) {
            AttestationPayload.None("Attestation disabled by EnrollmentConfig")
        } else {
            requestAppAttest(attestationChallenge)
        }

        return BiometricResult.Success(
            EnrollmentArtifact(
                alias = alias,
                publicKeySpkiDer = spkiDer,
                algorithm = KeyAlgorithm.ECDSA_P256_SHA256,
                securityLevel = HardwareSecurityLevel.SECURE_ENCLAVE,
                attestation = attestation
            )
        )
    }

    override suspend fun signChallenge(
        alias: String,
        challenge: ByteArray,
        prompt: PromptConfig
    ): BiometricResult<SignedChallenge> {
        if (!queryKeyExists(alias)) {
            return BiometricResult.Failure(BiometricError.KeyNotFound)
        }

        val laContext = LAContext().apply {
            localizedFallbackTitle = "" // Strictly disable device passcode fallback
            localizedReason = prompt.title
        }

        // Check enrollment state parity before triggering Secure Enclave prompt.
        val domainChanged = memScoped {
            val errVar = alloc<kotlinx.cinterop.ObjCObjectVar<NSError?>>()
            val canEval = laContext.canEvaluatePolicy(
                LAPolicyDeviceOwnerAuthenticationWithBiometrics,
                error = errVar.ptr
            )
            if (!canEval) {
                val mapped = IosErrorMapper.mapNSError(errVar.value, domainChanged = false)
                return BiometricResult.Failure(mapped)
            }
            val stored = loadDomainState(alias)
            val current = laContext.evaluatedPolicyDomainState
            stored != null && (current == null || !stored.isEqualToData(current))
        }

        if (domainChanged) {
            // Zero auto-heal: do NOT delete or recreate the key.
            return BiometricResult.Failure(BiometricError.KeyPermanentlyInvalidated)
        }

        return withCoreFoundationScope {
            memScoped {
                val query = track(
                    CFDictionaryCreateMutable(
                        kCFAllocatorDefault,
                        6,
                        kCFTypeDictionaryKeyCallBacks.ptr,
                        kCFTypeDictionaryValueCallBacks.ptr
                    )
                )!!
                CFDictionarySetValue(query, kSecClass, kSecClassKey)
                CFDictionarySetValue(query, kSecAttrApplicationTag, retainBridged(tagData(alias)))
                CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
                CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue)
                CFDictionarySetValue(query, kSecUseAuthenticationContext, retainBridged(laContext))

                val resultVar = alloc<CFTypeRefVar>()
                val status = SecItemCopyMatching(query, resultVar.ptr)
                if (status != errSecSuccess) {
                    return@withCoreFoundationScope BiometricResult.Failure(
                        IosErrorMapper.mapOSStatus(status, domainChanged = false)
                    )
                }

                val privateKey: SecKeyRef = track(resultVar.value?.reinterpret())
                    ?: return@withCoreFoundationScope BiometricResult.Failure(BiometricError.KeyNotFound)

                val challengeNsData = byteArrayToNsData(challenge)
                val challengeCfData = retainBridged(challengeNsData)!!.reinterpret<platform.CoreFoundation.__CFData>()

                val signError = alloc<CFErrorRefVar>()
                val sigCfData: CFDataRef = track(
                    SecKeyCreateSignature(
                        privateKey,
                        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                        challengeCfData,
                        signError.ptr
                    )
                ) ?: run {
                    val code = signError.value?.let { track(it); CFErrorGetCode(it).toInt() } ?: -1
                    return@withCoreFoundationScope BiometricResult.Failure(
                        IosErrorMapper.mapOSStatus(code, domainChanged = false)
                    )
                }

                val derSig = cfDataToByteArray(sigCfData)
                if (!CryptoFormatUtils.isValidEcdsaDerSignature(derSig)) {
                    return@withCoreFoundationScope BiometricResult.Failure(
                        BiometricError.PlatformError(-1, "Invalid ECDSA ASN.1 DER signature from Secure Enclave")
                    )
                }

                BiometricResult.Success(
                    SignedChallenge(
                        alias = alias,
                        signatureDer = derSig,
                        algorithm = KeyAlgorithm.ECDSA_P256_SHA256
                    )
                )
            }
        }
    }

    override suspend fun hasKey(alias: String): BiometricResult<Boolean> =
        BiometricResult.Success(queryKeyExists(alias))

    override suspend fun revokeKey(alias: String): BiometricResult<Unit> {
        deleteKeyInternal(alias)
        deleteDomainState(alias)
        return BiometricResult.Success(Unit)
    }

    private fun queryKeyExists(alias: String): Boolean = withCoreFoundationScope {
        memScoped {
            val noUiContext = LAContext().apply {
                interactionNotAllowed = true
            }
            val query = track(
                CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    5,
                    kCFTypeDictionaryKeyCallBacks.ptr,
                    kCFTypeDictionaryValueCallBacks.ptr
                )
            )!!
            CFDictionarySetValue(query, kSecClass, kSecClassKey)
            CFDictionarySetValue(query, kSecAttrApplicationTag, retainBridged(tagData(alias)))
            CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
            CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue)
            CFDictionarySetValue(query, kSecUseAuthenticationContext, retainBridged(noUiContext))

            val resultVar = alloc<CFTypeRefVar>()
            val status = SecItemCopyMatching(query, resultVar.ptr)
            resultVar.value?.let { track(it) }
            status == errSecSuccess || status == errSecInteractionNotAllowed
        }
    }

    private fun deleteKeyInternal(alias: String) {
        withCoreFoundationScope {
            val query = track(
                CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    3,
                    kCFTypeDictionaryKeyCallBacks.ptr,
                    kCFTypeDictionaryValueCallBacks.ptr
                )
            )!!
            CFDictionarySetValue(query, kSecClass, kSecClassKey)
            CFDictionarySetValue(query, kSecAttrApplicationTag, retainBridged(tagData(alias)))
            CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
            SecItemDelete(query)
        }
    }

    private fun storeDomainState(alias: String, domainState: NSData) {
        deleteDomainState(alias)
        withCoreFoundationScope {
            val query = track(
                CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    5,
                    kCFTypeDictionaryKeyCallBacks.ptr,
                    kCFTypeDictionaryValueCallBacks.ptr
                )
            )!!
            CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword)
            CFDictionarySetValue(query, kSecAttrService, retainBridged(domainService() as NSString))
            CFDictionarySetValue(query, kSecAttrAccount, retainBridged(alias as NSString))
            CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
            CFDictionarySetValue(query, kSecValueData, retainBridged(domainState))
            SecItemAdd(query, null)
        }
    }

    private fun loadDomainState(alias: String): NSData? = withCoreFoundationScope {
        memScoped {
            val query = track(
                CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    4,
                    kCFTypeDictionaryKeyCallBacks.ptr,
                    kCFTypeDictionaryValueCallBacks.ptr
                )
            )!!
            CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword)
            CFDictionarySetValue(query, kSecAttrService, retainBridged(domainService() as NSString))
            CFDictionarySetValue(query, kSecAttrAccount, retainBridged(alias as NSString))
            CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue)

            val resultVar = alloc<CFTypeRefVar>()
            val status = SecItemCopyMatching(query, resultVar.ptr)
            val dataRef = resultVar.value?.let { track(it) }
            if (status == errSecSuccess && dataRef != null) {
                val bytes = cfDataToByteArray(dataRef.reinterpret())
                byteArrayToNsData(bytes)
            } else {
                null
            }
        }
    }

    private fun deleteDomainState(alias: String) {
        withCoreFoundationScope {
            val query = track(
                CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    3,
                    kCFTypeDictionaryKeyCallBacks.ptr,
                    kCFTypeDictionaryValueCallBacks.ptr
                )
            )!!
            CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword)
            CFDictionarySetValue(query, kSecAttrService, retainBridged(domainService() as NSString))
            CFDictionarySetValue(query, kSecAttrAccount, retainBridged(alias as NSString))
            SecItemDelete(query)
        }
    }

    private suspend fun requestAppAttest(attestationChallenge: ByteArray): AttestationPayload {
        val service = DCAppAttestService.sharedService
        if (!service.supported) {
            return AttestationPayload.None("DCAppAttestService unsupported on this device or simulator")
        }

        val keyIdResult = suspendCancellableCoroutine<Result<String>> { cont ->
            service.generateKeyWithCompletionHandler { keyId, error ->
                if (!cont.isActive) return@generateKeyWithCompletionHandler
                if (keyId != null && error == null) {
                    cont.resume(Result.success(keyId))
                } else {
                    cont.resume(Result.failure(Exception(error?.localizedDescription ?: "App Attest key generation failed")))
                }
            }
        }

        val keyId = keyIdResult.getOrElse { err ->
            return AttestationPayload.None("DCAppAttestService unavailable: ${err.message ?: "error"}")
        }

        val challengeHash = sha256(attestationChallenge)
        val hashData = try {
            byteArrayToNsData(challengeHash)
        } finally {
            challengeHash.zeroize()
        }

        return suspendCancellableCoroutine { cont ->
            service.attestKey(keyId, clientDataHash = hashData) { attestationObject, error ->
                if (!cont.isActive) return@attestKey
                if (attestationObject != null && error == null) {
                    cont.resume(
                        AttestationPayload.IosAppAttest(
                            keyId = keyId,
                            attestationObjectCbor = nsDataToByteArray(attestationObject)
                        )
                    )
                } else {
                    cont.resume(
                        AttestationPayload.None("DCAppAttestService attestation failed: ${error?.localizedDescription ?: "error"}")
                    )
                }
            }
        }
    }

    private fun sha256(input: ByteArray): ByteArray {
        val digest = ByteArray(CC_SHA256_DIGEST_LENGTH)
        input.usePinned { inPin ->
            digest.usePinned { outPin ->
                CC_SHA256(
                    inPin.addressOf(0),
                    input.size.toUInt(),
                    outPin.addressOf(0).reinterpret()
                )
            }
        }
        return digest
    }

    private fun cfDataToByteArray(cfData: CFDataRef): ByteArray {
        val length = CFDataGetLength(cfData).toInt()
        if (length <= 0) return ByteArray(0)
        val ptr = CFDataGetBytePtr(cfData) ?: return ByteArray(0)
        return ByteArray(length).apply {
            usePinned { pinned ->
                memcpy(pinned.addressOf(0), ptr, length.toULong())
            }
        }
    }

    private fun nsDataToByteArray(data: NSData): ByteArray {
        val length = data.length.toInt()
        if (length <= 0) return ByteArray(0)
        val src = data.bytes ?: return ByteArray(0)
        return ByteArray(length).apply {
            usePinned { pinned ->
                memcpy(pinned.addressOf(0), src, length.toULong())
            }
        }
    }

    private fun byteArrayToNsData(bytes: ByteArray): NSData {
        if (bytes.isEmpty()) return NSData()
        return bytes.usePinned { pinned ->
            NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }
}
