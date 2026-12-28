package com.biometric.sdk

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Manages biometric-bound cryptographic keys and operations using AndroidKeyStore.
 */
internal class AndroidCryptoManager {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun createCryptoObject(operation: BiometricCryptoOperation): BiometricPrompt.CryptoObject {
        return when (operation) {
            is BiometricCryptoOperation.Sign -> {
                val privateKey = getOrCreateSigningKey(operation.keyAlias)
                val signature = Signature.getInstance("SHA256withECDSA").apply {
                    initSign(privateKey)
                }
                BiometricPrompt.CryptoObject(signature)
            }
            is BiometricCryptoOperation.Encrypt -> {
                val secretKey = getOrCreateAesKey(operation.keyAlias)
                val cipher = Cipher.getInstance(AES_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, secretKey)
                }
                BiometricPrompt.CryptoObject(cipher)
            }
            is BiometricCryptoOperation.Decrypt -> {
                val secretKey = getOrCreateAesKey(operation.keyAlias)
                val cipher = Cipher.getInstance(AES_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, operation.iv))
                }
                BiometricPrompt.CryptoObject(cipher)
            }
        }
    }

    fun executeOperation(
        operation: BiometricCryptoOperation,
        cryptoObject: BiometricPrompt.CryptoObject?
    ): ByteArray? {
        return when (operation) {
            is BiometricCryptoOperation.Sign -> {
                val signature = cryptoObject?.signature
                    ?: error("Missing Signature in CryptoObject")
                signature.update(operation.data)
                signature.sign()
            }
            is BiometricCryptoOperation.Encrypt -> {
                val cipher = cryptoObject?.cipher
                    ?: error("Missing Cipher in CryptoObject")
                val encrypted = cipher.doFinal(operation.plaintext)
                cipher.iv + encrypted
            }
            is BiometricCryptoOperation.Decrypt -> {
                val cipher = cryptoObject?.cipher
                    ?: error("Missing Cipher in CryptoObject")
                cipher.doFinal(operation.ciphertext)
            }
        }
    }

    private fun getOrCreateSigningKey(alias: String): PrivateKey {
        val existing = keyStore.getKey(alias, null) as? PrivateKey
        if (existing != null) return existing

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .build()

        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            .apply { initialize(spec) }
            .generateKeyPair()
            .private
    }

    private fun getOrCreateAesKey(alias: String): SecretKey {
        val existing = keyStore.getKey(alias, null) as? SecretKey
        if (existing != null) return existing

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .build()

        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val AES_TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
