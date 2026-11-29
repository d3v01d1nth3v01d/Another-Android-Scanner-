package com.saki.telemetry.baselineprofile

import androidx.benchmark.macro.junit4.BaselineProfileRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.LargeTest
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Generates Baseline and Startup Profiles for SAKI Telemetry (`com.saki.telemetry`).
 *
 * Run on a connected API 33+ device or Gradle Managed Device:
 * `./gradlew :app:generateReleaseBaselineProfile`
 */
@RunWith(AndroidJUnit4::class)
@LargeTest
class BaselineProfileGenerator {

    @get:Rule
    val rule = BaselineProfileRule()

    @Test
    fun generate() {
        val targetPackage = InstrumentationRegistry.getArguments().getString("targetAppId")
            ?: "com.saki.telemetry"

        rule.collect(
            packageName = targetPackage,
            includeInStartupProfile = true
        ) {
            pressHome()
            startActivityAndWait()

            // Exercise the primary 4-tab security console journeys and settings sheet
            // so ART precompiles navigation, Compose layout, and state-flow hot paths.
            val navTags = listOf(
                "nav_tab_audit",
                "nav_tab_governance",
                "nav_tab_journal",
                "nav_tab_network"
            )
            navTags.forEach { tag ->
                device.wait(Until.hasObject(By.res(tag)), 5_000L)
                device.findObject(By.res(tag))?.click()
                device.waitForIdle()
            }

            device.findObject(By.res("top_settings_button"))?.let { settingsButton ->
                settingsButton.click()
                device.waitForIdle()
                device.pressBack()
                device.waitForIdle()
            }
        }
    }
}
