plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.library)
}

kotlin {
    androidLibrary {
        namespace = "com.biometric.sdk"
        compileSdk = 37
        minSdk = 24

        withHostTestBuilder {}
    }

    iosX64()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonMain.dependencies {
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
        androidMain.dependencies {
            implementation(libs.androidx.biometric)
        }
        getByName("androidHostTest").dependencies {
            implementation(libs.junit)
        }
    }
}
