import org.gradle.api.artifacts.DependencyResolveDetails

pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "SakiTelemetry"
include(":app")
include(":baselineprofile")

// Enforce minimum patched versions for vulnerable transitive dependencies across all
// buildscript/plugin classpaths (AGP, Lint, KSP, Kotlin) and project configurations
// (:app, :baselineprofile, ktlint, test, etc.). Upgrade-only: never downgrades newer versions.
// Defined locally inside gradle.beforeProject to avoid capturing Settings for Configuration Cache compatibility.
gradle.beforeProject {
    fun isVersionLessThan(current: String?, target: String): Boolean {
        if (current.isNullOrBlank()) return true
        if (current == target) return false
        val currentBase = current.substringBefore('-')
        val targetBase = target.substringBefore('-')
        val currentParts = currentBase.split('.').map { it.toIntOrNull() ?: 0 }
        val targetParts = targetBase.split('.').map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(currentParts.size, targetParts.size)
        for (i in 0 until maxLen) {
            val c = currentParts.getOrElse(i) { 0 }
            val t = targetParts.getOrElse(i) { 0 }
            if (c != t) return c < t
        }
        val currentIsPrerelease = current.contains('-') &&
            !current.endsWith("-jre") && !current.endsWith("-android")
        val targetIsPrerelease = target.contains('-') &&
            !target.endsWith("-jre") && !target.endsWith("-android")
        return currentIsPrerelease && !targetIsPrerelease
    }

    val securityDependencyFloors = mapOf(
        // Bouncy Castle — keep provider, PKIX, and ASN.1 util aligned (alerts #24, #41, #58, #59, #61, #62; avoids CVE-2026-97873 in 1.86)
        "org.bouncycastle:bcprov-jdk18on" to "1.87",
        "org.bouncycastle:bcpkix-jdk18on" to "1.87",
        "org.bouncycastle:bcutil-jdk18on" to "1.87",
        // JDOM2 XXE (alert #17)
        "org.jdom:jdom2" to "2.0.6.1",
        // Wire protobuf decoder DoS — align multiplatform & JVM artifacts (alert #63)
        "com.squareup.wire:wire-runtime" to "6.4.7",
        "com.squareup.wire:wire-runtime-jvm" to "6.4.7",
        // jose4j compressed JWE DoS (alert #20)
        "org.bitbucket.b_c:jose4j" to "0.9.6",
        // Kotlin Gradle Plugin build cache deserialization & stdlib alignment (alerts #54, #2)
        // Intentionally excludes kotlin-compiler, kotlin-script-runtime, and kotlin-build-tools-api
        // so Detekt 2.0.0-alpha.6 keeps its bundled 2.4.10 compiler API.
        "org.jetbrains.kotlin:kotlin-gradle-plugin" to "2.4.21",
        "org.jetbrains.kotlin:kotlin-stdlib" to "2.4.21",
        "org.jetbrains.kotlin:kotlin-stdlib-common" to "2.4.21",
        "org.jetbrains.kotlin:kotlin-stdlib-jdk7" to "2.4.21",
        "org.jetbrains.kotlin:kotlin-stdlib-jdk8" to "2.4.21",
        "org.jetbrains.kotlin:kotlin-reflect" to "2.4.21",
        // Apache Commons Lang uncontrolled recursion (alert #13)
        "org.apache.commons:commons-lang3" to "3.20.0",
        // Apache HttpClient XSS — align httpclient & httpmime (alert #1)
        "org.apache.httpcomponents:httpclient" to "4.5.14",
        "org.apache.httpcomponents:httpmime" to "4.5.14",
        // Logback deserialization/ACE/path-traversal — 1.6.8 fixes #21, #42, #43 plus CVE-2026-13006 & CVE-2026-104721
        "ch.qos.logback:logback-core" to "1.6.8",
        "ch.qos.logback:logback-classic" to "1.6.8",
    )

    val enforceSecurityFloors: DependencyResolveDetails.() -> Unit = {
        val coord = "${requested.group}:${requested.name}"
        if (coord == "com.google.guava:guava") {
            val flavor = if (requested.version?.endsWith("-android") == true) "android" else "jre"
            val target = "33.8.0-$flavor"
            if (isVersionLessThan(requested.version, target)) {
                useVersion(target)
                because("Enforce patched Guava version for deserialization DoS remediation (alert #60)")
            }
        } else {
            securityDependencyFloors[coord]?.let { target ->
                if (isVersionLessThan(requested.version, target)) {
                    useVersion(target)
                    because("Enforce patched transitive dependency floor for Dependabot security remediation")
                }
            }
        }
    }

    buildscript.configurations.configureEach {
        resolutionStrategy.eachDependency(enforceSecurityFloors)
    }
    configurations.configureEach {
        resolutionStrategy.eachDependency(enforceSecurityFloors)
    }
}
