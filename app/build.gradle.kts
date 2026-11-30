plugins {
    alias(libs.plugins.saki.android.application)
    alias(libs.plugins.saki.android.compose)
    alias(libs.plugins.androidx.baselineprofile)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "com.saki.telemetry"

    defaultConfig {
        applicationId = "com.saki.telemetry"
        versionCode = 150
        versionName = "1.5.0-sim"
    }

    buildFeatures {
        // Scoped exclusively to :app for debug-only Timber gating and Stage 2 Shizuku AIDL
        buildConfig = true
        aidl = true
    }
}

baselineProfile {
    // Generate profiles explicitly via :app:generateReleaseBaselineProfile rather than requiring
    // an attached emulator/device during every CI or local release build.
    automaticGenerationDuringBuild = false
    mergeIntoMain = true
    saveInSrc = true
    dexLayoutOptimization = true
}

dependencies {
    implementation(projects.core.model)
    implementation(projects.core.engine)
    implementation(projects.core.security)
    implementation(projects.core.data)
    implementation(projects.core.work)

    implementation(libs.androidx.core.ktx)
    implementation(libs.bundles.lifecycle.compose)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.startup.runtime)
    implementation(libs.androidx.profileinstaller)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)
    implementation(libs.timber)

    baselineProfile(projects.baselineprofile)
    lintChecks(projects.lintChecks)

    debugImplementation(libs.leakcanary.android)

    testImplementation(libs.androidx.room.runtime)
    testImplementation(libs.bundles.android.unit.test)
}
