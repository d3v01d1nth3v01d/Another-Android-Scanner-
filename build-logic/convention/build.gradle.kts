import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    `kotlin-dsl`
}

group = "com.saki.telemetry.buildlogic"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    compileOnly(libs.android.gradlePlugin)
    compileOnly(libs.kotlin.gradlePlugin)
    compileOnly(libs.compose.gradlePlugin)
    compileOnly(libs.ksp.gradlePlugin)
    compileOnly(libs.room.gradlePlugin)
}

tasks {
    validatePlugins {
        enableStricterValidation = true
        failOnWarning = true
    }
}

gradlePlugin {
    plugins {
        register("jvmLibrary") {
            id = "saki.jvm.library"
            implementationClass = "com.saki.telemetry.buildlogic.JvmLibraryConventionPlugin"
        }
        register("androidLibrary") {
            id = "saki.android.library"
            implementationClass = "com.saki.telemetry.buildlogic.AndroidLibraryConventionPlugin"
        }
        register("androidApplication") {
            id = "saki.android.application"
            implementationClass = "com.saki.telemetry.buildlogic.AndroidApplicationConventionPlugin"
        }
        register("androidCompose") {
            id = "saki.android.compose"
            implementationClass = "com.saki.telemetry.buildlogic.AndroidComposeConventionPlugin"
        }
        register("androidRoom") {
            id = "saki.android.room"
            implementationClass = "com.saki.telemetry.buildlogic.AndroidRoomConventionPlugin"
        }
    }
}
