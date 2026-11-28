package com.saki.telemetry.reporting

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.sp
import com.saki.telemetry.R
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.data.GovernanceControlEntity
import com.saki.telemetry.engine.RustAnomalyVerdict
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportWatermarker {
    fun buildSignedEvidenceReport(
        vault: VaultSnapshot,
        verdicts: List<RustAnomalyVerdict>,
        controls: List<GovernanceControlEntity>
    ): String {
        val formatter = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US)
        val generatedAt = formatter.format(Date())
        val verifiedCount = controls.count { it.isVerified }

        val body = buildString {
            appendLine("================================================================")
            appendLine("SAKI ${SakProvenance.RELEASE_VERSION} — WATERMARKED SECURITY EVIDENCE REPORT")
            appendLine("================================================================")
            appendLine("Architect / Lead : ${SakProvenance.ARCHITECT_LEAD}")
            appendLine("Generated At     : $generatedAt")
            appendLine("Origin Token     : ${SakProvenance.ORIGIN_TOKEN}")
            appendLine("Integrity Seal   : ${SakProvenance.INTEGRITY_SEAL}")
            appendLine("Protocol Version : ${SakProvenance.WRAPPER_PROTOCOL_VERSION}")
            appendLine("Vault Auth State : ${vault.authState.name} (KeyGen #${vault.keyGeneration})")
            appendLine("Key Fingerprint  : ${vault.activeKeyFingerprint}")
            appendLine("Loopback TLS Pin : ${vault.loopbackTlsPin}")
            if (vault.autoPatchSynthesized != null) {
                appendLine("Auto-Patch Tag   : ${vault.autoPatchSynthesized}")
            }
            appendLine("GRC Attestation  : $verifiedCount / ${controls.size} PurpleSec v0.9 controls verified")
            appendLine()
            appendLine("--- RECENT ANOMALY VERDICTS (${verdicts.size}) ---")
            verdicts.take(25).forEach { v ->
                appendLine(
                    "[${v.threatTier.nistCsfCode}] ${v.flowId} | Score=${"%.2f".format(v.severityScore)} | " +
                        "Entropy=${"%.2f".format(v.shannonEntropy)}b/B | ${v.sourceIp}->${v.destinationIp}:${v.destinationPort}/${v.protocol} | " +
                        "HikariBlocked=${v.hikariPortBlocked} | ${v.primaryVector}"
                )
                v.iocArtifacts.forEach { ioc ->
                    appendLine("   IOC[${ioc.type}/${ioc.confidence}]: ${ioc.indicator}")
                }
            }
        }

        val reportSha256 = SakProvenance.signEvidencePayload(body)
        return buildString {
            append(body)
            appendLine()
            appendLine("----------------------------------------------------------------")
            appendLine("REPORT SHA-256 WATERMARK: $reportSha256")
            appendLine("----------------------------------------------------------------")
        }
    }

    fun shareEvidenceReport(context: Context, reportText: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(
                Intent.EXTRA_SUBJECT,
                "SAKI ${SakProvenance.RELEASE_VERSION} Signed Telemetry Evidence Report"
            )
            putExtra(Intent.EXTRA_TEXT, reportText)
        }
        val chooser = Intent.createChooser(
            intent,
            context.getString(R.string.export_share_chooser_title)
        )
        context.startActivity(chooser)
    }
}

@Composable
fun SakSecurityWatermarkOverlay(
    enabled: Boolean,
    modifier: Modifier = Modifier
) {
    if (!enabled) return
    val textMeasurer = rememberTextMeasurer()
    val watermarkLine = "SAKI v1.3-BETA • ${SakProvenance.ARCHITECT_LEAD} • SEAL ${SakProvenance.INTEGRITY_SEAL.take(8).uppercase()}"
    val royalPurple = MaterialTheme.colorScheme.primary

    Canvas(modifier = modifier.fillMaxSize()) {
        val measured = textMeasurer.measure(
            text = watermarkLine,
            style = TextStyle(
                color = royalPurple.copy(alpha = 0.085f),
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.6.sp
            )
        )
        val stepX = measured.size.width + 130f
        val stepY = 170f
        rotate(degrees = -28f, pivot = Offset(size.width / 2f, size.height / 2f)) {
            var y = -size.height * 0.4f
            var row = 0
            while (y < size.height * 1.4f) {
                var x = -size.width * 0.4f + if (row % 2 == 0) 0f else stepX * 0.5f
                while (x < size.width * 1.4f) {
                    drawText(
                        textLayoutResult = measured,
                        topLeft = Offset(x, y)
                    )
                    x += stepX
                }
                y += stepY
                row++
            }
        }
    }
}
