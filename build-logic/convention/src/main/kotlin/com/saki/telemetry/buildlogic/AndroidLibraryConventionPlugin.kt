package com.saki.telemetry.buildlogic

import com.android.build.api.dsl.LibraryExtension
import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension

/**
 * Convention plugin for Android library modules (`:core:security`, `:core:data`, `:core:work`).
 *
 * Uses AGP 9.5's typed [LibraryExtension] and built-in Kotlin support (no legacy `kotlin-android`),
 * disables unused build features (BuildConfig, AIDL, RenderScript, ResValues, Shaders) by default,
 * and standardizes SDK versions, JVM target, unit-test resources, and Lint settings.
 */
class AndroidLibraryConventionPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        with(target) {
            pluginManager.apply("com.android.library")

            val compileSdkMajor = libs.versionInt("compileSdk")
            val compileSdkMinor = libs.versionInt("compileSdkMinor")
            val minSdkVersion = libs.versionInt("minSdk")

            extensions.configure<LibraryExtension> {
                compileSdk {
                    version = release(compileSdkMajor) {
                        minorApiLevel = compileSdkMinor
                    }
                }

                defaultConfig {
                    minSdk = minSdkVersion
                    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
                }

                compileOptions {
                    sourceCompatibility = JavaVersion.VERSION_17
                    targetCompatibility = JavaVersion.VERSION_17
                }

                buildFeatures {
                    buildConfig = false
                    aidl = false
                    resValues = false
                    shaders = false
                }

                testOptions {
                    unitTests {
                        isIncludeAndroidResources = true
                    }
                }

                lint {
                    abortOnError = true
                    warningsAsErrors = false
                    lintConfig = isolated.rootProject.projectDirectory.file("config/lint/lint.xml").asFile
                }
            }

            extensions.findByType(KotlinAndroidProjectExtension::class.java)?.apply {
                compilerOptions {
                    jvmTarget.set(JvmTarget.JVM_17)
                }
            }
        }
    }
}
