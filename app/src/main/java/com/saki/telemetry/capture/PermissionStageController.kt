/*
 * Copyright 2026 SAKI Telemetry Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.saki.telemetry.capture

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.annotation.Keep
import androidx.core.content.ContextCompat
import rikka.shizuku.Shizuku

@Keep
enum class TelemetryStage(
    val stageNumber: Int,
    val label: String,
    val description: String
) {
    STAGE_0_SIMULATION(
        stageNumber = 0,
        label = "Stage 0: Isolated Simulation (0 Permissions)",
        description = "Isolated deterministic heuristic evaluation with zero runtime permissions required."
    ),
    STAGE_1_NETWORK_SENSORY(
        stageNumber = 1,
        label = "Stage 1: Local VPN & Magnetometer Telemetry",
        description = "Local scoped TUN packet inspection loop and hardware magnetometer EMF sensing."
    ),
    STAGE_2_ELEVATED_SHIZUKU(
        stageNumber = 2,
        label = "Stage 2: Shizuku Diagnostic Bridge (UID 2000)",
        description = "Elevated socket table audit via isolated AIDL UserService running in app_process."
    )
}

/**
 * Evaluates Stage 0, Stage 1, and Stage 2 readiness, prerequisites, and runtime permission states.
 */
class PermissionStageController {

    fun prepareVpnIntent(context: Context): Intent? {
        return try {
            VpnService.prepare(context)
        } catch (e: Exception) {
            null
        }
    }

    fun isVpnPrepared(context: Context): Boolean {
        return prepareVpnIntent(context) == null
    }

    fun isNotificationPermissionGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    fun getMissingStage1Permissions(context: Context): List<String> {
        val missing = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (!isNotificationPermissionGranted(context)) {
                missing.add(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        return missing
    }

    fun isShizukuAvailable(): Boolean {
        return try {
            Shizuku.pingBinder()
        } catch (e: Throwable) {
            false
        }
    }

    fun isShizukuPermissionGranted(): Boolean {
        return try {
            if (!Shizuku.pingBinder()) return false
            if (Shizuku.isPreV11()) {
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            } else {
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            }
        } catch (e: Throwable) {
            false
        }
    }

    fun evaluateActiveStage(
        stage1VpnActive: Boolean,
        stage2ShizukuActive: Boolean
    ): TelemetryStage {
        return when {
            stage2ShizukuActive -> TelemetryStage.STAGE_2_ELEVATED_SHIZUKU
            stage1VpnActive -> TelemetryStage.STAGE_1_NETWORK_SENSORY
            else -> TelemetryStage.STAGE_0_SIMULATION
        }
    }
}
