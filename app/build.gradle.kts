import java.util.Base64

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "dev.appdoctor"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.appdoctor.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    // Подпись релиза.
    // 1) Если заданы переменные SIGN_* (секреты GitHub) — используется ваш ключ.
    // 2) Иначе — тестовый ключ из app/keystore (публичный, только для личных сборок).
    signingConfigs {
        create("shared") {
            val b64 = System.getenv("SIGN_KEYSTORE_B64")
            if (!b64.isNullOrBlank()) {
                val f = project.layout.buildDirectory.file("ci-signing.keystore").get().asFile
                f.parentFile.mkdirs()
                f.writeBytes(Base64.getMimeDecoder().decode(b64.trim()))
                storeFile = f
                storePassword = System.getenv("SIGN_STORE_PASS")
                keyAlias = System.getenv("SIGN_KEY_ALIAS")
                keyPassword = System.getenv("SIGN_KEY_PASS")?.takeIf { it.isNotBlank() }
                    ?: System.getenv("SIGN_STORE_PASS")
            } else {
                storeFile = file("keystore/appdoctor-test.p12")
                storePassword = "appdoctor"
                keyAlias = "appdoctor"
                keyPassword = "appdoctor"
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("shared")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
            signingConfig = signingConfigs.getByName("shared")
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
