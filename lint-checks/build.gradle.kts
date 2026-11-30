plugins {
    alias(libs.plugins.saki.jvm.library)
}

tasks.named<Jar>("jar") {
    manifest {
        attributes(
            "Lint-Registry-v2" to "com.saki.telemetry.lint.SakiIssueRegistry"
        )
    }
}

dependencies {
    compileOnly(libs.android.lint.api)
    compileOnly(libs.android.lint.checks)

    testImplementation(libs.android.lint)
    testImplementation(libs.android.lint.tests)
    testImplementation(libs.android.testutils)
    testImplementation(libs.junit)
}
