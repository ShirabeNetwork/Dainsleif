// SPDX-License-Identifier: GPL-3.0-or-later
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.dainsleif.demo"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.dainsleif.demo"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            // MVP ABI matrix: arm64-v8a (physical devices) + x86_64 (AVD CI regression)
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DANDROID_STL=c++_static",
                    "-DDAINSLEIF_BUILD_TESTS=OFF"
                )
                targets += listOf("dainsleif_core", "dainsleif_embedded")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("../../../CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildFeatures {
        prefab = true
    }

    packaging {
        jniLibs {
            // Required for Android 15/16 16 KB page-aligned direct mmap of .so libraries.
            useLegacyPackaging = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.webkit:webkit:1.12.1")

    // Tier 1 Native / ART Prefab dependencies (optional alongside FetchAndroidPrefabDeps)
    implementation("com.bytedance.android:shadowhook:2.0.1")
    implementation("com.bytedance:bytehook:1.1.2")

    // Tier 1 Network Stack Matrix: OkHttp + Official Cronet Embedded
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.chromium.net:cronet-embedded:119.6045.31")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
}
