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
package com.saki.telemetry.ui.components

import android.app.Activity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.FiberManualRecord
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.saki.telemetry.capture.LiveStageUiState
import com.saki.telemetry.capture.LiveTelemetryStageCoordinator
import com.saki.telemetry.capture.TelemetryStage
import com.saki.telemetry.ui.theme.LocalSakiColors

@Composable
fun LiveTelemetryStageCard(
    stageState: LiveStageUiState,
    coordinator: LiveTelemetryStageCoordinator?,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current

    val vpnConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            coordinator?.startStage1Vpn()
        }
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .testTag("live_telemetry_stage_card"),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Layers,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Telemetry Operational Stage",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }

                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = when (stageState.activeStage) {
                        TelemetryStage.STAGE_0_SIMULATION -> MaterialTheme.colorScheme.secondaryContainer
                        TelemetryStage.STAGE_1_NETWORK_SENSORY -> LocalSakiColors.current.elevated.copy(alpha = 0.2f)
                        TelemetryStage.STAGE_2_ELEVATED_SHIZUKU -> LocalSakiColors.current.critical.copy(alpha = 0.2f)
                    }
                ) {
                    Text(
                        text = "STAGE ${stageState.activeStage.stageNumber}",
                        style = MaterialTheme.typography.labelSmall,
                        color = when (stageState.activeStage) {
                            TelemetryStage.STAGE_0_SIMULATION -> MaterialTheme.colorScheme.onSecondaryContainer
                            TelemetryStage.STAGE_1_NETWORK_SENSORY -> LocalSakiColors.current.elevated
                            TelemetryStage.STAGE_2_ELEVATED_SHIZUKU -> LocalSakiColors.current.critical
                        },
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Text(
                text = stageState.activeStage.description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

            // Stage 1 Toggle: VPN & Magnetometer
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.VpnLock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Stage 1: Local VPN & EMF Sensor",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    Text(
                        text = "Inspects local loop packet frames and ambient magnetometer telemetry",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Switch(
                    checked = stageState.stage1Running,
                    onCheckedChange = { enable ->
                        if (enable) {
                            val vpnIntent = coordinator?.permissionController?.prepareVpnIntent(context)
                            if (vpnIntent != null) {
                                vpnConsentLauncher.launch(vpnIntent)
                            } else {
                                coordinator?.startStage1Vpn()
                            }
                        } else {
                            coordinator?.stopStage1Vpn()
                        }
                    },
                    modifier = Modifier.testTag("stage1_switch")
                )
            }

            // Stage 2 Toggle: Privileged Shizuku Diagnostic Bridge
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.tertiary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Stage 2: Shizuku UID 2000 Bridge",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    Text(
                        text = "Read-only socket snapshot audit via isolated app_process service",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Switch(
                    checked = stageState.stage2Running,
                    onCheckedChange = { enable ->
                        if (enable) {
                            coordinator?.startStage2Shizuku()
                        } else {
                            coordinator?.stopStage2Shizuku()
                        }
                    },
                    modifier = Modifier.testTag("stage2_switch")
                )
            }

            // Auto-PCAP on Alert
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Auto-Capture PCAP on Alert",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Flushes SHA-256 verified PCAP slice to filesDir/captures on Critical/Elevated",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Switch(
                    checked = stageState.autoPcapOnAlert,
                    onCheckedChange = { coordinator?.setAutoPcapOnAlert(it) },
                    modifier = Modifier.testTag("auto_pcap_switch")
                )
            }

            // Status / Last PCAP Info
            if (!stageState.lastPcapSlicePath.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHighest,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = "Flight Recorder Slice Captured",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "File: ${stageState.lastPcapSlicePath}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (!stageState.lastPcapSha256.isNullOrBlank()) {
                            Text(
                                text = "SHA-256: ${stageState.lastPcapSha256.take(24)}...",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.outline
                            )
                        }
                    }
                }
            }

            if (stageState.statusMessage.isNotBlank()) {
                Text(
                    text = stageState.statusMessage,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
