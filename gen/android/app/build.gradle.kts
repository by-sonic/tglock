import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}
val appVersion: String? = tauriProperties.getProperty("tauri.android.versionName")

// The permanent signing key lives outside the repository. Without it (a fork,
// another machine) the release build falls back to the local debug key: it
// installs and runs, but cannot update a published APK. See docs/ANDROID.md.
val signing = Properties().apply {
    val file = File(System.getProperty("user.home"), ".tglock/signing.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

/**
 * 2.0.0-beta.24 -> 20000024, 2.0.0-rc.1 -> 20000501, 2.0.0 -> 20000999.
 *
 * Tauri ignores the prerelease part, so every 2.0.0 beta would share one
 * versionCode and Android could not tell an update from a downgrade.
 */
fun versionCodeOf(version: String): Int {
    val match = Regex("""(\d{1,2})\.(\d{1,2})\.(\d{1,2})(?:-(beta|rc)\.(\d{1,3}))?""").matchEntire(version)
        ?: throw GradleException("No versionCode rule for version $version")
    val (major, minor, patch, stage, number) = match.destructured
    if (stage.isNotEmpty() && number.toInt() !in 1..498) {
        throw GradleException("Prerelease number must be 1..498: $version")
    }
    val build = when (stage) {
        "beta" -> number.toInt()
        "rc" -> 500 + number.toInt()
        else -> 999
    }
    return ((major.toInt() * 100 + minor.toInt()) * 100 + patch.toInt()) * 1000 + build
}

android {
    compileSdk = 36
    ndkVersion = "28.0.13004108"
    namespace = "com.bysonic.tglock"
    defaultConfig {
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        applicationId = "com.bysonic.tglock"
        minSdk = 24
        targetSdk = 36
        versionCode = appVersion?.let { versionCodeOf(it) } ?: 1
        versionName = appVersion ?: "1.0"
    }
    signingConfigs {
        if (signing.isNotEmpty()) {
            create("release") {
                storeFile = File(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("keyPassword")
            }
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
            packaging {
                jniLibs.keepDebugSymbols.add("*/arm64-v8a/*.so")
                jniLibs.keepDebugSymbols.add("*/armeabi-v7a/*.so")
                jniLibs.keepDebugSymbols.add("*/x86/*.so")
                jniLibs.keepDebugSymbols.add("*/x86_64/*.so")
            }
        }
        getByName("release") {
            signingConfig = signingConfigs.getByName(if (signing.isEmpty()) "debug" else "release")
            isMinifyEnabled = true
            proguardFiles(
                *fileTree(".") { include("**/*.pro") }
                    .plus(getDefaultProguardFile("proguard-android-optimize.txt"))
                    .toList().toTypedArray()
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
    buildFeatures {
        buildConfig = true
    }
}

rust {
    rootDirRel = "../../../"
}

dependencies {
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.4")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.0")
}

apply(from = "tauri.build.gradle.kts")