package com.saki.telemetry.buildlogic

import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.withType
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension

/**
 * Convention plugin for pure-JVM Kotlin modules (`:core:model`, `:core:engine`).
 *
 * Keeps domain models, cryptographic primitives, heuristic detection, and report
 * generation completely decoupled from Android SDK / AAPT2 / Robolectric overhead.
 */
class JvmLibraryConventionPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        with(target) {
            pluginManager.apply("org.jetbrains.kotlin.jvm")

            extensions.configure<JavaPluginExtension> {
                sourceCompatibility = JavaVersion.VERSION_17
                targetCompatibility = JavaVersion.VERSION_17
            }

            extensions.configure<KotlinJvmProjectExtension> {
                compilerOptions {
                    jvmTarget.set(JvmTarget.JVM_17)
                }
            }

            val maxWorkers = gradle.startParameter.maxWorkerCount.coerceAtLeast(1)
            tasks.withType<Test>().configureEach {
                maxParallelForks = minOf(
                    maxWorkers,
                    (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 4)
                )
            }
        }
    }
}
