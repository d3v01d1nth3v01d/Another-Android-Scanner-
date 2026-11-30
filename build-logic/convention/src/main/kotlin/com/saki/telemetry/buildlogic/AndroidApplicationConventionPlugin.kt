package com.saki.telemetry.buildlogic

import com.android.build.api.dsl.ApplicationExtension
import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension

/**
 * Convention plugin for the `:app` Android application module.
 *
 * Enforces AGP 9.5 typed [ApplicationExtension], built-in Kotlin, release R8 minification &
 * resource shrinking, anti-leak artifact hardening (`vcsInfo`, `dependenciesInfo`, disabled
 * unused build features), and transitive dependency Lint checks.
 */
class AndroidApplicationConventionPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        with(target) {
            pluginManager.apply("com.android.application")

            val compileSdkMajor = libs.versionInt("compileSdk")
            val compileSdkMinor = libs.versionInt("compileSdkMinor")
            val minSdkVersion = libs.versionInt("minSdk")
            val targetSdkVersion = libs.versionInt("targetSdk")

            extensions.configure<ApplicationExtension> {
                compileSdk {
                    version = release(compileSdkMajor) {
                        minorApiLevel = compileSdkMinor
                    }
                }

                defaultConfig {
                    minSdk = minSdkVersion
                    targetSdk = targetSdkVersion
                    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
                }

                // Prevent leaking library inventory or VCS commit/remote metadata inside release artifacts
                dependenciesInfo {
                    includeInApk = false
                    includeInBundle = false
                }

                buildTypes {
                    release {
                        isDebuggable = false
                        isMinifyEnabled = true
                        isShrinkResources = true
                        isCrunchPngs = true
                        vcsInfo {
                            include = false
                        }
                        proguardFiles(
                            getDefaultProguardFile("proguard-android-optimize.txt"),
                            "proguard-rules.pro"
                        )
                    }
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

                packaging {
                    resources {
                        excludes += setOf(
                            "/META-INF/{AL2.0,LGPL2.1}",
                            "/META-INF/*.version",
                            "DebugProbesKt.bin"
                        )
                    }
                }

                testOptions {
                    unitTests {
                        isIncludeAndroidResources = true
                    }
                }

                lint {
                    abortOnError = true
                    warningsAsErrors = false
                    checkDependencies = true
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
