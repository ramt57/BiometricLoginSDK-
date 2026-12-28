package com.biometric.sample

import androidx.compose.ui.window.ComposeUIViewController
import com.biometric.sdk.IosBankBiometricSdk
import platform.UIKit.UIViewController

fun MainViewController(): UIViewController {
    val sdk = IosBankBiometricSdk()
    val viewModel = SampleViewModel(
        sdk = sdk,
        platformName = "IOS",
        defaultServerUrl = "http://127.0.0.1:8080"
    )
    return ComposeUIViewController {
        SampleDiagnosticScreen(viewModel)
    }
}
