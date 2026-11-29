plugins {
    alias(libs.plugins.saki.android.library)
    alias(libs.plugins.saki.android.room)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "com.saki.telemetry.data"
}

dependencies {
    api(projects.core.model)
    api(libs.androidx.datastore.preferences)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(projects.core.engine)
    testImplementation(libs.bundles.android.unit.test)
}
