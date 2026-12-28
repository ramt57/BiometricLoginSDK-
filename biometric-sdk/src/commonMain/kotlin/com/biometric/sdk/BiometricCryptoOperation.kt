package com.biometric.sdk

/**
 * Represents a cryptographic operation bound to biometric authentication.
 */
sealed interface BiometricCryptoOperation {
    val keyAlias: String

    data class Sign(
        override val keyAlias: String,
        val data: ByteArray
    ) : BiometricCryptoOperation {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Sign) return false
            return keyAlias == other.keyAlias && data.contentEquals(other.data)
        }

        override fun hashCode(): Int = 31 * keyAlias.hashCode() + data.contentHashCode()
    }

    data class Encrypt(
        override val keyAlias: String,
        val plaintext: ByteArray
    ) : BiometricCryptoOperation {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Encrypt) return false
            return keyAlias == other.keyAlias && plaintext.contentEquals(other.plaintext)
        }

        override fun hashCode(): Int = 31 * keyAlias.hashCode() + plaintext.contentHashCode()
    }

    data class Decrypt(
        override val keyAlias: String,
        val ciphertext: ByteArray,
        val iv: ByteArray
    ) : BiometricCryptoOperation {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Decrypt) return false
            return keyAlias == other.keyAlias &&
                ciphertext.contentEquals(other.ciphertext) &&
                iv.contentEquals(other.iv)
        }

        override fun hashCode(): Int {
            var result = keyAlias.hashCode()
            result = 31 * result + ciphertext.contentHashCode()
            result = 31 * result + iv.contentHashCode()
            return result
        }
    }
}
