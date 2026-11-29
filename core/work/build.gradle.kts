plugins {
    alias(libs.plugins.saki.android.library)
}

android {
    namespace = "com.saki.telemetry.work"

    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
    }
}

dependencies {
    api(projects.core.model)
    api(projects.core.engine)
    api(libs.androidx.work.runtime.ktx)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(projects.core.data)
    testImplementation(libs.androidx.room.runtime)
    testImplementation(libs.androidx.work.testing)
    testImplementation(libs.bundles.android.unit.test)
}
