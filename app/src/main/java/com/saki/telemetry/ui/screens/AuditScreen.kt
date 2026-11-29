package com.saki.telemetry.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.saki.telemetry.R
import com.saki.telemetry.engine.AuditProgressState
import com.saki.telemetry.engine.AuditWorkloadSize
import com.saki.telemetry.model.SimulationRunRecord
import com.saki.telemetry.ui.theme.LocalSakiColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AuditScreen(
    progress: AuditProgressState,
    history: List<SimulationRunRecord>,
    onSelectWorkload: (AuditWorkloadSize) -> Unit,
    onStartAudit: () -> Unit,
    onAbortAudit: () -> Unit,
    modifier: Modifier = Modifier
) {
    val extended = LocalSakiColors.current

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("audit_screen_list"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "audit_header") {
            Column {
                Text(
                    text = stringResource(R.string.audit_screen_title),
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.audit_screen_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item(key = "audit_controller_card") {
            Card(
                shape = MaterialTheme.shapes.large,
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainer
                ),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "WorkManager Job • State: ${progress.workStateLabel}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.secondary
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        AuditWorkloadSize.entries.forEach { size ->
                            FilterChip(
                                selected = progress.selectedWorkload == size,
                                onClick = { onSelectWorkload(size) },
                                enabled = !progress.isRunning,
                                modifier = Modifier
                                    .weight(1f)
                                    .minimumInteractiveComponentSize()
                                    .testTag("workload_chip_${size.name.lowercase()}"),
                                label = {
                                    Text(
                                        text = size.label,
                                        style = MaterialTheme.typography.labelLarge
                                    )
                                }
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    // 33 / 33 / 33 / 1 Synthetic Distribution Strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(10.dp)
                            .clip(RoundedCornerShape(5.dp)),
                        horizontalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(0.33f)
                                .fillMaxSize()
                                .background(extended.baseline)
                        )
                        Box(
                            modifier = Modifier
                                .weight(0.33f)
                                .fillMaxSize()
                                .background(extended.elevated)
                        )
                        Box(
                            modifier = Modifier
                                .weight(0.33f)
                                .fillMaxSize()
                                .background(extended.critical)
                        )
                        Box(
                            modifier = Modifier
                                .weight(0.03f)
                                .fillMaxSize()
                                .background(extended.shtf)
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    if (progress.totalCount > 0) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${progress.processedCount} / ${progress.totalCount} flows",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "${progress.flowsPerSecond} flows/s • ${progress.durationMs}ms",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.secondary
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        LinearProgressIndicator(
                            progress = { progress.progressFraction },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(8.dp)
                                .clip(RoundedCornerShape(4.dp)),
                            color = MaterialTheme.colorScheme.primary,
                            trackColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        )
                        Spacer(modifier = Modifier.height(12.dp))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            BucketStatTile(
                                title = "33% Base",
                                rule = "< 2.0",
                                passed = progress.baselinePassed,
                                total = progress.baselineCount,
                                accent = extended.baseline,
                                modifier = Modifier.weight(1f)
                            )
                            BucketStatTile(
                                title = "33% Elev",
                                rule = "5.5..7.5",
                                passed = progress.elevatedPassed,
                                total = progress.elevatedCount,
                                accent = extended.elevated,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            BucketStatTile(
                                title = "33% Crit",
                                rule = ">= 8.0",
                                passed = progress.criticalPassed,
                                total = progress.criticalCount,
                                accent = extended.critical,
                                modifier = Modifier.weight(1f)
                            )
                            BucketStatTile(
                                title = "1% Fault",
                                rule = "NaN/Inf",
                                passed = progress.faultPassed,
                                total = progress.faultCount,
                                accent = extended.shtf,
                                modifier = Modifier.weight(1f)
                            )
                        }

                        if (progress.allAssertionsPassed && !progress.isRunning) {
                            Spacer(modifier = Modifier.height(12.dp))
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = extended.baselineContainer,
                                border = BorderStroke(1.dp, extended.baseline.copy(alpha = 0.5f))
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Verified,
                                        contentDescription = null,
                                        tint = extended.baseline,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = "All Synthetic Rule Assertions Passed • Run ${progress.lastCompletedRunId ?: "Done"}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = extended.baseline
                                    )
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(14.dp))
                    }

                    if (progress.isRunning) {
                        Button(
                            onClick = onAbortAudit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .minimumInteractiveComponentSize()
                                .testTag("abort_self_audit_button"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = extended.critical,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Stop,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(text = stringResource(R.string.audit_cancel_button))
                        }
                    } else {
                        Button(
                            onClick = onStartAudit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .minimumInteractiveComponentSize()
                                .testTag("run_self_audit_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.PlayArrow,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(text = "${stringResource(R.string.audit_run_button)} (${progress.selectedWorkload.label})")
                        }
                    }
                }
            }
        }

        item(key = "history_title") {
            Text(
                text = "${stringResource(R.string.audit_history_title)} (${history.size})",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }

        if (history.isEmpty()) {
            item(key = "empty_history") {
                Card(
                    shape = MaterialTheme.shapes.medium,
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Text(
                        text = stringResource(R.string.audit_empty_history),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(18.dp)
                    )
                }
            }
        } else {
            items(history, key = { it.id }) { run ->
                SimulationHistoryCard(run = run)
            }
        }
    }
}

@Composable
private fun BucketStatTile(
    title: String,
    rule: String,
    passed: Int,
    total: Int,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    color = accent
                )
                Text(
                    text = rule,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "$passed / $total pass",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@Composable
private fun SimulationHistoryCard(run: SimulationRunRecord) {
    val extended = LocalSakiColors.current
    val fmt = SimpleDateFormat("MMM dd • HH:mm:ss", Locale.US)

    Card(
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = if (run.allAssertionsPassed) extended.baseline else extended.critical,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "${run.runId} • ${run.totalFlows} flows",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                Text(
                    text = fmt.format(Date(run.completedAtEpochMs)),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "${run.flowsPerSecond} flows/s (${run.durationMs}ms) • Base ${run.baselinePassed}/${run.baselineCount} • Elev ${run.elevatedPassed}/${run.elevatedCount} • Crit ${run.criticalPassed}/${run.criticalCount} • Fault ${run.faultPassed}/${run.faultCount}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.secondary
            )
        }
    }
}
