package com.saki.telemetry.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.saki.telemetry.R
import com.saki.telemetry.core.SessionAuthState
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.engine.ThreatTier
import com.saki.telemetry.ui.theme.LocalSakiColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun tierAccentColor(tier: ThreatTier): Color {
    val extended = LocalSakiColors.current
    return when (tier) {
        ThreatTier.BASELINE -> extended.baseline
        ThreatTier.ELEVATED -> extended.elevated
        ThreatTier.CRITICAL -> extended.critical
        ThreatTier.SENSOR_FAULT -> extended.shtf
    }
}

@Composable
fun tierContainerColor(tier: ThreatTier): Color {
    val extended = LocalSakiColors.current
    return when (tier) {
        ThreatTier.BASELINE -> extended.baselineContainer
        ThreatTier.ELEVATED -> extended.elevatedContainer
        ThreatTier.CRITICAL -> extended.criticalContainer
        ThreatTier.SENSOR_FAULT -> extended.shtfContainer
    }
}

@Composable
fun VaultSecurityBanner(
    vault: VaultSnapshot,
    onRotateKeys: () -> Unit,
    onRestoreNominal: () -> Unit,
    modifier: Modifier = Modifier
) {
    val extended = LocalSakiColors.current
    val targetAccent = when (vault.authState) {
        SessionAuthState.NOMINAL -> extended.baseline
        SessionAuthState.ELEVATED_WATCH -> extended.elevated
        SessionAuthState.SIMULATED_LOCKDOWN -> extended.shtf
    }
    val targetBg = when (vault.authState) {
        SessionAuthState.NOMINAL -> MaterialTheme.colorScheme.surfaceContainer
        SessionAuthState.ELEVATED_WATCH -> extended.elevatedContainer
        SessionAuthState.SIMULATED_LOCKDOWN -> extended.shtfContainer
    }
    val animatedAccent by animateColorAsState(targetAccent, spring(), label = "vaultAccent")
    val animatedBg by animateColorAsState(targetBg, spring(), label = "vaultBg")

    val statusText = when (vault.authState) {
        SessionAuthState.NOMINAL -> stringResource(R.string.vault_status_nominal)
        SessionAuthState.ELEVATED_WATCH -> stringResource(R.string.vault_status_watch)
        SessionAuthState.SIMULATED_LOCKDOWN -> stringResource(R.string.vault_status_lockdown)
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = animatedBg),
        border = BorderStroke(1.dp, animatedAccent.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(animatedAccent.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = when (vault.authState) {
                                SessionAuthState.NOMINAL -> Icons.Rounded.VerifiedUser
                                SessionAuthState.ELEVATED_WATCH -> Icons.Rounded.WarningAmber
                                SessionAuthState.SIMULATED_LOCKDOWN -> Icons.Rounded.GppBad
                            },
                            contentDescription = statusText,
                            tint = animatedAccent,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = statusText,
                            style = MaterialTheme.typography.labelLarge,
                            color = animatedAccent
                        )
                        Text(
                            text = "KeyGen #${vault.keyGeneration} • ID ${vault.keyId}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Spacer(modifier = Modifier.width(8.dp))

                if (vault.authState == SessionAuthState.SIMULATED_LOCKDOWN) {
                    Button(
                        onClick = onRestoreNominal,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("vault_restore_button"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = animatedAccent,
                            contentColor = MaterialTheme.colorScheme.onPrimary
                        )
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.vault_recover_action),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                } else {
                    OutlinedButton(
                        onClick = onRotateKeys,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("vault_rotate_button"),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Key,
                            contentDescription = stringResource(R.string.cd_rotate_keys),
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.vault_rotate_action),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Backend: ${vault.storageBackend} • Alias: ${vault.keyAlias}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = vault.lastRotationReason,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.85f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            vault.degradedWarning?.let { warning ->
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Security Posture: $warning",
                    style = MaterialTheme.typography.labelSmall,
                    color = extended.elevated,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VerdictTelemetryCard(
    verdict: FlowAnomalyVerdict,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val accent = tierAccentColor(verdict.threatTier)
    val badgeBg = tierContainerColor(verdict.threatTier)
    val timeFormatter = SimpleDateFormat("HH:mm:ss", Locale.US)

    Card(
        modifier = modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.medium)
            .clickable(onClick = onClick)
            .testTag("verdict_card_${verdict.flowId}"),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(
            width = if (verdict.sensorFaultDetected) 1.5.dp else 1.dp,
            color = if (verdict.sensorFaultDetected) accent else MaterialTheme.colorScheme.outline
        )
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(accent)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = verdict.primaryVector,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = badgeBg,
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.5f))
                ) {
                    Text(
                        text = String.format(Locale.US, "%.1f / 10", verdict.severityScore),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "${verdict.sourceIp} -> ${verdict.destinationIp}:${verdict.destinationPort}/${verdict.protocol}  •  ${timeFormatter.format(Date(verdict.evaluatedAtEpochMs))}",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.secondary
            )

            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = verdict.explanation,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = String.format(Locale.US, "Entropy %.2f b/B", verdict.shannonEntropy),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.width(10.dp))
                LinearProgressIndicator(
                    progress = { (verdict.shannonEntropy / 8.0f).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .weight(1f)
                        .height(5.dp)
                        .clip(RoundedCornerShape(3.dp)),
                    color = accent,
                    trackColor = MaterialTheme.colorScheme.surfaceContainerHigh
                )
            }

            Spacer(modifier = Modifier.height(10.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (verdict.isSimulated) {
                    TelemetryPill(
                        label = "SIMULATED",
                        accent = MaterialTheme.colorScheme.secondary,
                        container = MaterialTheme.colorScheme.surfaceContainerHigh
                    )
                }
                TelemetryPill(
                    label = verdict.threatTier.nistCsfCode,
                    accent = accent,
                    container = badgeBg
                )
                if (verdict.hikariRestrictedPortMatch) {
                    TelemetryPill(
                        label = "POLICY PORT MATCH",
                        accent = LocalSakiColors.current.critical,
                        container = LocalSakiColors.current.criticalContainer,
                        leadingIcon = Icons.Rounded.Block
                    )
                }
                if (verdict.iocArtifacts.isNotEmpty()) {
                    TelemetryPill(
                        label = "${verdict.iocArtifacts.size} IOCs",
                        accent = MaterialTheme.colorScheme.primary,
                        container = MaterialTheme.colorScheme.primaryContainer
                    )
                }
                if (verdict.validationWarnings.isNotEmpty()) {
                    TelemetryPill(
                        label = "${verdict.validationWarnings.size} Input Warning(s)",
                        accent = LocalSakiColors.current.elevated,
                        container = LocalSakiColors.current.elevatedContainer
                    )
                }
            }
        }
    }
}

@Composable
fun TelemetryPill(
    label: String,
    accent: Color,
    container: Color,
    leadingIcon: androidx.compose.ui.graphics.vector.ImageVector? = null
) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = container,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (leadingIcon != null) {
                Icon(
                    imageVector = leadingIcon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(12.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = accent
            )
        }
    }
}

@Composable
fun VerdictForensicSheetContent(
    verdict: FlowAnomalyVerdict,
    signatureVerified: Boolean,
    onDismiss: () -> Unit
) {
    val accent = tierAccentColor(verdict.threatTier)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = verdict.primaryVector,
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "${verdict.flowId} • ${verdict.threatTier.nistCsfCode}",
                    style = MaterialTheme.typography.labelMedium,
                    color = accent
                )
            }
            IconButton(
                onClick = onDismiss,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("close_forensic_sheet_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Close,
                    contentDescription = stringResource(R.string.cd_close_sheet)
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        Spacer(modifier = Modifier.height(12.dp))

        ForensicRow("Telemetry Source", if (verdict.isSimulated) "SIMULATED (Synthetic)" else "COLLECTED")
        ForensicRow("Detector Engine", verdict.detectorEngineId)
        ForensicRow("Endpoint", "${verdict.sourceIp} -> ${verdict.destinationIp}:${verdict.destinationPort}/${verdict.protocol}")
        ForensicRow(
            "Severity Score",
            String.format(Locale.US, "%.2f / 10.0 (%s)", verdict.severityScore, verdict.threatTier.label)
        )
        ForensicRow("Shannon Entropy", String.format(Locale.US, "%.3f bits/byte", verdict.shannonEntropy))
        ForensicRow(
            "Port Policy",
            if (verdict.hikariRestrictedPortMatch) "MATCHED (Policy Only — No Active Block)" else "ALLOWED"
        )
        ForensicRow("Signing Key", verdict.signingKeyAlias)
        ForensicRow(
            "HMAC-SHA256",
            "${verdict.evidenceSignature.take(24)}... (${if (signatureVerified) "VERIFIED" else "UNVERIFIED"})"
        )

        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = verdict.explanation,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        if (verdict.validationWarnings.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Input Validation Warnings",
                style = MaterialTheme.typography.titleSmall,
                color = LocalSakiColors.current.elevated
            )
            verdict.validationWarnings.forEach { warning ->
                Text(
                    text = "• $warning",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        if (verdict.iocArtifacts.isNotEmpty()) {
            Spacer(modifier = Modifier.height(14.dp))
            Text(
                text = "Extracted IOC Artifacts (64 KB Cap Enforced)",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(modifier = Modifier.height(8.dp))
            verdict.iocArtifacts.forEach { ioc ->
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = ioc.type,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.secondary
                            )
                            Text(
                                text = ioc.indicator,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Text(
                            text = ioc.confidence,
                            style = MaterialTheme.typography.labelSmall,
                            color = accent
                        )
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun ForensicRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
