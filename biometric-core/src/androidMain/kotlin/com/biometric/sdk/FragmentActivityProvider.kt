package com.biometric.sdk

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.lang.ref.WeakReference

/**
 * Lifecycle-aware weak reference holder for the hosting [FragmentActivity].
 *
 * Automatically clears references when the activity is destroyed or explicitly unbound
 * so configuration changes and finished activities never leak memory.
 */
class FragmentActivityProvider {
    @Volatile
    private var activityRef: WeakReference<FragmentActivity>? = null

    @Volatile
    private var boundObserver: LifecycleEventObserver? = null

    fun bind(activity: FragmentActivity) {
        val current = activityRef?.get()
        if (current === activity && !activity.isDestroyed && !activity.isFinishing) {
            return
        }
        unbind()

        val observer = LifecycleEventObserver { source, event ->
            if (event == Lifecycle.Event.ON_DESTROY && activityRef?.get() === source) {
                activityRef = null
                boundObserver = null
            }
        }
        activityRef = WeakReference(activity)
        boundObserver = observer
        activity.lifecycle.addObserver(observer)
    }

    fun unbind() {
        val activity = activityRef?.get()
        val observer = boundObserver
        if (activity != null && observer != null) {
            activity.lifecycle.removeObserver(observer)
        }
        activityRef = null
        boundObserver = null
    }

    internal fun currentActivity(): FragmentActivity? {
        val activity = activityRef?.get() ?: return null
        if (activity.isFinishing || activity.isDestroyed) {
            unbind()
            return null
        }
        return activity
    }
}
