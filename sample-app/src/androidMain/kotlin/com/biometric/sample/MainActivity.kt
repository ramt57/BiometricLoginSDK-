package com.biometric.sample

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.biometric.sdk.AndroidBankBiometricSdk
import com.biometric.sdk.FragmentActivityProvider

class MainActivity : FragmentActivity() {

    private val activityProvider = FragmentActivityProvider()
    private lateinit var viewModel: SampleViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        activityProvider.bind(this)

        val sdk = AndroidBankBiometricSdk(
            context = applicationContext,
            activityProvider = activityProvider
        )
        viewModel = SampleViewModel(
            sdk = sdk,
            platformName = "ANDROID",
            defaultServerUrl = "http://127.0.0.1:8080"
        )

        setContent {
            SampleDiagnosticScreen(viewModel)
        }
    }

    override fun onDestroy() {
        activityProvider.unbind()
        super.onDestroy()
    }
}
