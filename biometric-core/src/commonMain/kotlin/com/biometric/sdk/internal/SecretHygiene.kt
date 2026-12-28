package com.biometric.sdk.internal

/**
 * Secret hygiene helpers ensuring sensitive buffers are cleared and logs never emit raw key material.
 */
internal fun ByteArray.zeroize() {
    fill(0)
}

internal fun redactedBytes(bytes: ByteArray): String = "[REDACTED ${bytes.size} bytes]"

internal fun redactedChain(chain: List<ByteArray>): String = "[REDACTED ${chain.size} certificates]"
