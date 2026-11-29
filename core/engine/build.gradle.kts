plugins {
    alias(libs.plugins.saki.jvm.library)
}

dependencies {
    api(projects.core.model)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
