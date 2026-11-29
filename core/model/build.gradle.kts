plugins {
    alias(libs.plugins.saki.jvm.library)
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    api(libs.androidx.annotation)
    api(libs.kotlinx.coroutines.core)
    api(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
