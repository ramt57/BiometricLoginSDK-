import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.library)
    alias(libs.plugins.kover)
    `maven-publish`
}

group = "com.biometric"
version = "1.0.0"

kotlin {
    android {
        namespace = "com.biometric.sdk"
        compileSdk = 37
        minSdk = 28

        withHostTestBuilder {}

        optimization {
            consumerKeepRules.apply {
                publish = true
                file("consumer-rules.pro")
            }
        }
    }

    val xcf = XCFramework("BiometricCore")
    listOf(
        iosArm64(),
        iosSimulatorArm64()
    ).forEach { iosTarget ->
        iosTarget.binaries.framework {
            baseName = "BiometricCore"
            isStatic = true
            xcf.add(this)
        }
    }

    sourceSets {
        commonMain.dependencies {
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines.test)
        }
        androidMain.dependencies {
            implementation(libs.androidx.biometric)
        }
        getByName("androidHostTest").dependencies {
            implementation(libs.junit)
        }
    }
}

kover {
    reports {
        filters {
            excludes {
                classes(
                    "com.biometric.sdk.Android*",
                    "com.biometric.sdk.FragmentActivityProvider*",
                    "com.biometric.sdk.Ios*",
                    "com.biometric.sdk.CoreFoundationScope*"
                )
            }
        }
        verify {
            rule("commonMain-min-coverage") {
                minBound(90)
            }
        }
    }
}
