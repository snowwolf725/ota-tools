plugins {
    id("com.android.application")
}

android {
    namespace = "app.ota.extractor"
    compileSdk = 37

    defaultConfig {
        applicationId = "app.ota.extractor"
        minSdk = 26
        targetSdk = 37
        versionCode = 12
        versionName = "0.1.11"
        // The bundled Rust ota_extractor binary is arm64 only.
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // No release keystore: sign with the debug key so the APK installs for testing.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            // Extract libota_extractor.so to nativeLibraryDir so it can be
            // executed as a standalone binary (the jniLibs executable trick).
            useLegacyPackaging = true
        }
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}
