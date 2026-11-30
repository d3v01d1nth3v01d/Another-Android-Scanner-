plugins {
    alias(libs.plugins.saki.android.library)
}

android {
    namespace = "com.saki.telemetry.security"
}

dependencies {
    api(projects.core.model)

    testImplementation(libs.bundles.android.unit.test)
}
