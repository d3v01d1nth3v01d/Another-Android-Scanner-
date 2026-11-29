# `build-logic` — Composite Gradle Convention Plugins

Composite build (`includeBuild("build-logic")`) housing reusable, Configuration-Cache and Project-Isolation safe convention plugins shared across all modules via [`gradle/libs.versions.toml`](../gradle/libs.versions.toml).

## Convention Plugins

| Plugin ID | Implementation | Responsibility |
| --- | --- | --- |
| `saki.jvm.library` | `JvmLibraryConventionPlugin` | Pure-JVM Kotlin (`org.jetbrains.kotlin.jvm`), Java 17 target, parallel JUnit forks |
| `saki.android.library` | `AndroidLibraryConventionPlugin` | AGP 9.5 `LibraryExtension`, built-in Kotlin, `compileSdk` 37.1, minimal `buildFeatures`, Lint |
| `saki.android.application` | `AndroidApplicationConventionPlugin` | AGP 9.5 `ApplicationExtension`, R8/resource shrinking, anti-leak `vcsInfo`/`dependenciesInfo` disabled, transitive Lint |
| `saki.android.compose` | `AndroidComposeConventionPlugin` | Kotlin Compose compiler plugin, centralized Compose BOM, UI/Material3/tooling |
| `saki.android.room` | `AndroidRoomConventionPlugin` | Room Gradle Plugin (`androidx.room`) + KSP with relocatable `room { schemaDirectory(...) }` |

## Why Composite Build on Gradle 9.9?
Gradle 9.9 introduces incremental Kotlin DSL compilation via the Kotlin Build Tools API, avoiding full script recompilation across subprojects when non-ABI edits occur in `build-logic/`.
