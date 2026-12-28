# Consumer R8/ProGuard rules for :biometric-core
-keep interface com.biometric.sdk.BankBiometricSdk { *; }
-keep class com.biometric.sdk.AndroidBankBiometricSdk { *; }
-keep class com.biometric.sdk.FragmentActivityProvider { *; }
-keep class com.biometric.sdk.BiometricCapability { *; }
-keep class com.biometric.sdk.EnrollmentConfig { *; }
-keep class com.biometric.sdk.EnrollmentArtifact { *; }
-keep interface com.biometric.sdk.AttestationPayload { *; }
-keep class com.biometric.sdk.AttestationPayload$** { *; }
-keep class com.biometric.sdk.PromptConfig { *; }
-keep class com.biometric.sdk.SignedChallenge { *; }
-keep interface com.biometric.sdk.BiometricResult { *; }
-keep class com.biometric.sdk.BiometricResult$** { *; }
-keep interface com.biometric.sdk.BiometricError { *; }
-keep class com.biometric.sdk.BiometricError$** { *; }
-keep enum com.biometric.sdk.BiometricType { *; }
-keep enum com.biometric.sdk.HardwareSecurityLevel { *; }
-keep enum com.biometric.sdk.UnavailabilityReason { *; }
-keep enum com.biometric.sdk.KeyAlgorithm { *; }

# Preserve AndroidX BiometricPrompt callbacks and Keystore reflection/lifecycle integration
-keep class androidx.biometric.BiometricPrompt** { *; }
-keep class androidx.biometric.BiometricManager** { *; }
-keep class androidx.lifecycle.LifecycleEventObserver { *; }
