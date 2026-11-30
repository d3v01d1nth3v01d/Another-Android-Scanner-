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
import androidx.annotation.Keep
import com.saki.telemetry.data.AppPreferencesRepository
import com.saki.telemetry.engine.CoreKernelOrchestrator
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.ThreatTier
import com.saki.telemetry.shizuku.ShizukuTelemetryBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import timber.log.Timber
import java.io.File

@Keep
data class LiveStageUiState(
    val activeStage: TelemetryStage = TelemetryStage.STAGE_0_SIMULATION,
    val stage1Running: Boolean = false,
    val stage2Running: Boolean = false,
    val autoPcapOnAlert: Boolean = true,
    val lastPcapSlicePath: String? = null,
    val lastPcapSha256: String? = null,
    val statusMessage: String = ""
)

/**
 * Coordinates Stage 0 (simulation), Stage 1 (local VPN + sensors + PCAP flight recorder),
 * and Stage 2 (Shizuku UID 2000 diagnostic bridge) with [CoreKernelOrchestrator].
 */
class LiveTelemetryStageCoordinator(
    private val context: Context,
    private val orchestrator: CoreKernelOrchestrator,
    private val preferencesRepository: AppPreferencesRepository,
    val pcapWriter: RingBufferPcapWriter = RingBufferPcapWriter(),
    val permissionController: PermissionStageController = PermissionStageController(),
    val sensorCollector: Stage1SensorCollector = Stage1SensorCollector(context),
    val shizukuBridge: ShizukuTelemetryBridge = ShizukuTelemetryBridge(context)
) {
    private val scope = CoroutineScope(Dispatchers.Default + Job())

    private val _uiState = MutableStateFlow(
        LiveStageUiState(
            activeStage = TelemetryStage.STAGE_0_SIMULATION,
            statusMessage = "Stage 0: Isolated Simulation active (0 permissions required)."
        )
    )
    val uiState: StateFlow<LiveStageUiState> = _uiState.asStateFlow()

    init {
        // Wire VPN telemetry sink
        SakiVpnService.telemetrySink = { rawPayload, packetBytes ->
            onVpnPacketReceived(rawPayload, packetBytes)
        }

        // Sync preferences
        scope.launch {
            preferencesRepository.settings.collect { settings ->
                _uiState.update { it.copy(autoPcapOnAlert = settings.autoPcapOnAlert) }
            }
        }
    }

    private fun onVpnPacketReceived(rawPayload: FlowTelemetryPayload, packetBytes: ByteArray) {
        pcapWriter.appendPacket(packetBytes)
        val enrichedPayload = rawPayload.copy(
            emfSensorReading = sensorCollector.emfReading.value,
            wifiTofMeters = sensorCollector.wifiTofMeters.value
        )

        scope.launch {
            val verdict = orchestrator.evaluateAndOrchestrate(
                payload = enrichedPayload,
                persistToVault = true,
                enforceRetention = true,
                persistOnlyAnomalies = true
            )

            if (_uiState.value.autoPcapOnAlert && (verdict.threatTier == ThreatTier.CRITICAL || verdict.threatTier == ThreatTier.ELEVATED)) {
                flushAlertPcapSlice()
            }
        }
    }

    fun startStage1Vpn() {
        try {
            sensorCollector.start()
            SakiVpnService.startService(context)
            _uiState.update { current ->
                current.copy(
                    stage1Running = true,
                    activeStage = permissionController.evaluateActiveStage(
                        stage1VpnActive = true,
                        stage2ShizukuActive = current.stage2Running
                    ),
                    statusMessage = "Stage 1 active: Local TUN VPN inspection and magnetometer online."
                )
            }
        } catch (e: Exception) {
            Timber.e(e, "Error starting Stage 1 VPN")
            _uiState.update { it.copy(statusMessage = "Error activating Stage 1: ${e.message}") }
        }
    }

    fun stopStage1Vpn() {
        try {
            SakiVpnService.stopService(context)
            sensorCollector.stop()
            _uiState.update { current ->
                val newStage = permissionController.evaluateActiveStage(
                    stage1VpnActive = false,
                    stage2ShizukuActive = current.stage2Running
                )
                current.copy(
                    stage1Running = false,
                    activeStage = newStage,
                    statusMessage = if (newStage == TelemetryStage.STAGE_0_SIMULATION) {
                        "Stage 0: Isolated Simulation active."
                    } else {
                        "Stage 2 active."
                    }
                )
            }
        } catch (e: Exception) {
            Timber.e(e, "Error stopping Stage 1 VPN")
        }
    }

    fun startStage2Shizuku() {
        if (!permissionController.isShizukuAvailable()) {
            _uiState.update { it.copy(statusMessage = "Shizuku service is not running on this device.") }
            return
        }
        if (!permissionController.isShizukuPermissionGranted()) {
            _uiState.update { it.copy(statusMessage = "Shizuku permission not granted by user.") }
            return
        }

        shizukuBridge.bindUserService()
        shizukuBridge.startPolling(
            scope = scope,
            intervalMs = 3000L,
            onPayload = { payload ->
                scope.launch {
                    orchestrator.evaluateAndOrchestrate(
                        payload = payload,
                        persistToVault = true,
                        enforceRetention = true,
                        persistOnlyAnomalies = true
                    )
                }
            }
        )

        _uiState.update { current ->
            current.copy(
                stage2Running = true,
                activeStage = TelemetryStage.STAGE_2_ELEVATED_SHIZUKU,
                statusMessage = "Stage 2 active: Shizuku diagnostic bridge (UID 2000) polling live sockets."
            )
        }
    }

    fun stopStage2Shizuku() {
        shizukuBridge.stopPolling()
        shizukuBridge.unbindUserService()
        _uiState.update { current ->
            val newStage = permissionController.evaluateActiveStage(
                stage1VpnActive = current.stage1Running,
                stage2ShizukuActive = false
            )
            current.copy(
                stage2Running = false,
                activeStage = newStage,
                statusMessage = if (newStage == TelemetryStage.STAGE_1_NETWORK_SENSORY) {
                    "Stage 1 active: Local VPN and sensors."
                } else {
                    "Stage 0: Isolated Simulation active."
                }
            )
        }
    }

    fun setAutoPcapOnAlert(enabled: Boolean) {
        scope.launch {
            preferencesRepository.setAutoPcapOnAlert(enabled)
            _uiState.update { it.copy(autoPcapOnAlert = enabled) }
        }
    }

    fun flushAlertPcapSlice(): RingBufferPcapWriter.PcapSliceResult? {
        val capturesDir = File(context.filesDir, "captures")
        capturesDir.mkdirs()
        val file = File(capturesDir, "saki_alert_${System.currentTimeMillis()}.pcap")
        return try {
            val result = pcapWriter.writeSliceToFile(file)
            _uiState.update {
                it.copy(
                    lastPcapSlicePath = file.name,
                    lastPcapSha256 = result.sha256Hex
                )
            }
            Timber.i("Flushed alert PCAP slice: ${file.name} (${result.packetCount} pkts, SHA-256=${result.sha256Hex})")
            result
        } catch (e: Exception) {
            Timber.e(e, "Error flushing PCAP slice")
            null
        }
    }

    fun refreshCapabilities(message: String? = null) {
        _uiState.update { current ->
            current.copy(
                statusMessage = message ?: current.statusMessage
            )
        }
    }
}
