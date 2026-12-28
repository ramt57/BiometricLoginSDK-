package com.biometric.sdk

/**
 * Configuration for a biometric authentication prompt.
 */
data class BiometricAuthRequest(
    val title: String,
    val subtitle: String? = null,
    val description: String? = null,
    val negativeButtonText: String = "Cancel",
    val allowDeviceCredential: Boolean = false,
    val cryptoOperation: BiometricCryptoOperation? = null
) {
    init {
        require(title.isNotBlank()) { "title must not be blank" }
        if (!allowDeviceCredential) {
            require(negativeButtonText.isNotBlank()) {
                "negativeButtonText must not be blank when allowDeviceCredential is false"
            }
        }
    }
}
