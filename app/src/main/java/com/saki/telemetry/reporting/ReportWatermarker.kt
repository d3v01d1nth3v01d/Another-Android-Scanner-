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
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.data.GovernanceControlEntity
import com.saki.telemetry.engine.FlowAnomalyVerdict
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object ReportWatermarker {
    fun buildSignedEvidenceReport(
        vault: VaultSnapshot,
        cryptoVault: SakCryptoVault,
        boundsPolicy: EvidenceBoundsPolicy,
        verdicts: List<FlowAnomalyVerdict>,
        controls: List<GovernanceControlEntity>
    ): String {
        val formatter = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val generatedAt = formatter.format(Date())
        val verifiedCount = controls.count { it.isVerified }

        val body = buildString {
            appendLine("================================================================")
            appendLine("SAKI ${SakProvenance.RELEASE_VERSION} — SIMULATED TELEMETRY REPORT")
            appendLine("NOTICE: ALL FLOWS ARE SYNTHETIC / SIMULATED (NO LIVE CAPTURE)")
            appendLine("================================================================")
            appendLine("Telemetry Mode   : ${SakProvenance.TELEMETRY_MODE}")
            appendLine("Detector Engine  : ${SakProvenance.DETECTOR_ENGINE_ID}")
            appendLine("Generated At     : $generatedAt")
            appendLine("Session State    : ${vault.authState.name} (KeyGen #${vault.keyGeneration})")
            appendLine("Signing Key      : ${vault.keyAlias} (ID=${vault.keyId})")
            appendLine("Signing Backend  : ${vault.storageBackend}")
            appendLine("GRC Checklist    : $verifiedCount / ${controls.size} items reviewed")
            appendLine()
            appendLine("--- RECENT SIMULATED VERDICTS (${verdicts.size}) ---")
            verdicts.take(25).forEach { v ->
                val safeFlowId = boundsPolicy.sanitizeForSingleLineExport(v.flowId)
                val safeVector = boundsPolicy.sanitizeForSingleLineExport(v.primaryVector)
                val safeSrc = boundsPolicy.sanitizeForSingleLineExport(v.sourceIp)
                val safeDst = boundsPolicy.sanitizeForSingleLineExport(v.destinationIp)
                val modeTag = if (v.isSimulated) "SIM" else "CAP"
                appendLine(
                    "[$modeTag][${v.threatTier.nistCsfCode}] $safeFlowId | Score=${String.format(Locale.US, "%.2f", v.severityScore)} | " +
                        "Entropy=${String.format(Locale.US, "%.2f", v.shannonEntropy)}b/B | $safeSrc->$safeDst:${v.destinationPort}/${v.protocol} | " +
                        "RestrictedPort=${v.hikariPortBlocked} | $safeVector"
                )
                v.iocArtifacts.forEach { ioc ->
                    val safeIndicator = boundsPolicy.sanitizeForSingleLineExport(ioc.indicator)
                    appendLine("   IOC[${ioc.type}/${ioc.confidence}]: $safeIndicator")
                }
            }
        }

        val signed = cryptoVault.signEvidence(body)
        return buildString {
            append(body)
            appendLine()
            appendLine("----------------------------------------------------------------")
            appendLine("REPORT SIGNATURE (${signed.algorithm} / ${signed.keyAlias}):")
            appendLine(signed.signatureHex)
            appendLine("----------------------------------------------------------------")
        }
    }

    fun shareEvidenceReport(context: Context, reportText: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(
                Intent.EXTRA_SUBJECT,
                "SAKI ${SakProvenance.RELEASE_VERSION} Simulated Telemetry Report (HMAC-SHA256 Signed)"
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
    val watermarkLine = "SIMULATED TELEMETRY • SAKI ${SakProvenance.RELEASE_VERSION} • DEMO MODE"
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
