package com.biometric.sdk

import kotlinx.cinterop.ExperimentalForeignApi
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRef
import platform.Foundation.CFBridgingRetain

/**
 * Deterministic CoreFoundation ownership scope that releases all tracked CFTypeRef allocations
 * in reverse allocation order upon exit, preventing native memory leaks.
 */
@OptIn(ExperimentalForeignApi::class)
internal class CoreFoundationScope {
    private val ownedRefs = mutableListOf<CFTypeRef>()

    /**
     * Registers a CoreFoundation reference obtained from a Create/Copy Apple API (+1 retain).
     */
    fun <T : CFTypeRef?> track(ref: T): T {
        if (ref != null) {
            ownedRefs.add(ref)
        }
        return ref
    }

    /**
     * Bridges a Kotlin/Foundation object into a retained CFTypeRef tracked by this scope.
     */
    fun retainBridged(obj: Any): CFTypeRef? {
        val ref = CFBridgingRetain(obj)
        if (ref != null) {
            ownedRefs.add(ref)
        }
        return ref
    }

    fun releaseAll() {
        for (i in ownedRefs.indices.reversed()) {
            CFRelease(ownedRefs[i])
        }
        ownedRefs.clear()
    }
}

internal inline fun <T> withCoreFoundationScope(block: CoreFoundationScope.() -> T): T {
    val scope = CoreFoundationScope()
    return try {
        scope.block()
    } finally {
        scope.releaseAll()
    }
}
