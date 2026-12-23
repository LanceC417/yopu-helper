plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.yopu.helper"
    compileSdk = 36
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "com.yopu.helper"
        minSdk = 36
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        val platformClient = providers.environmentVariable("YOPU_OAUTH_CLIENT_ID").orNull.orEmpty().trim()
        val ideClient = providers.environmentVariable("YOPU_DEVECO_APP_ID").orNull.orEmpty().trim()
        require(ideClient.isEmpty() || (platformClient.isEmpty() && ideClient.matches(Regex("[0-9]{1,64}"))))
        val oauthClient = when {
            ideClient.isNotEmpty() -> "deveco.$ideClient"
            platformClient.isNotEmpty() -> platformClient
            else -> "deveco.1007"
        }
        require(oauthClient.matches(Regex("[A-Za-z0-9_.-]*")))
        buildConfigField("String", "OAUTH_CLIENT_ID", "\"$oauthClient\"")

        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.31.6"
        }
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    // 单元测试使用真实的 org.json，而非 android.jar 里的抛异常桩
    testImplementation(libs.json)

    debugImplementation(libs.androidx.compose.ui.tooling)
}
