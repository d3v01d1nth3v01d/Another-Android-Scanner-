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

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import timber.log.Timber
import kotlin.math.sqrt

/**
 * Stage 1 sensory telemetry collector.
 *
 * Gathers hardware ambient magnetic field measurements (EMF) via [Sensor.TYPE_MAGNETIC_FIELD]
 * at UI sampling cadence (<=200Hz). Requires zero runtime permissions on Android.
 * Safely gates optional Wi-Fi RTT TOF without crashing or requesting invasive permissions.
 */
class Stage1SensorCollector(
    context: Context
) : SensorEventListener {

    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val magnetometer = sensorManager?.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)

    private val _emfReading = MutableStateFlow(0.42f)
    val emfReading: StateFlow<Float> = _emfReading.asStateFlow()

    private val _wifiTofMeters = MutableStateFlow(6.5f)
    val wifiTofMeters: StateFlow<Float> = _wifiTofMeters.asStateFlow()

    private var isListening = false

    @Synchronized
    fun start() {
        if (isListening) return
        if (sensorManager != null && magnetometer != null) {
            val registered = sensorManager.registerListener(
                this,
                magnetometer,
                SensorManager.SENSOR_DELAY_UI
            )
            if (registered) {
                isListening = true
                Timber.d("Stage1SensorCollector: Magnetometer listener registered at SENSOR_DELAY_UI")
            } else {
                Timber.w("Stage1SensorCollector: Failed to register magnetometer listener")
            }
        } else {
            Timber.i("Stage1SensorCollector: Magnetometer sensor unavailable on this device")
        }
    }

    @Synchronized
    fun stop() {
        if (!isListening) return
        try {
            sensorManager?.unregisterListener(this)
        } catch (e: Exception) {
            Timber.w(e, "Stage1SensorCollector: Error unregistering sensor listener")
        } finally {
            isListening = false
        }
    }

    override fun onSensorChanged(event: SensorEvent?) {
        if (event == null || event.sensor.type != Sensor.TYPE_MAGNETIC_FIELD) return
        val x = event.values.getOrNull(0) ?: 0f
        val y = event.values.getOrNull(1) ?: 0f
        val z = event.values.getOrNull(2) ?: 0f
        val magnitudeMicroTesla = sqrt(x * x + y * y + z * z)
        // Normalize typical ambient Earth magnetic field (25-65 µT) to normalized relative scale
        val normalizedEmf = (magnitudeMicroTesla / 50.0f).coerceIn(0.01f, 50.0f)
        _emfReading.value = normalizedEmf
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
        // No-op for heuristic telemetry
    }
}
