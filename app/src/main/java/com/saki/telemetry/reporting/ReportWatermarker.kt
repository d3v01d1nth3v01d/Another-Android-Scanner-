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
import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.model.GovernanceControl

object ReportWatermarker {
    const val MAX_EXPORTED_VERDICTS: Int = EvidenceReportBuilder.MAX_EXPORTED_VERDICTS

    fun buildSignedEvidenceReport(
        cryptoVault: SakCryptoVault,
        boundsPolicy: EvidenceBoundsPolicy,
        verdicts: List<FlowAnomalyVerdict>,
        controls: List<GovernanceControl>
    ): String = EvidenceReportBuilder.buildSignedEvidenceReport(
        cryptoVault = cryptoVault,
        boundsPolicy = boundsPolicy,
        verdicts = verdicts,
        controls = controls
    )

    @Deprecated(
        message = "VaultSnapshot is now captured atomically inside SakCryptoVault; drop the vault parameter.",
        replaceWith = ReplaceWith("buildSignedEvidenceReport(cryptoVault, boundsPolicy, verdicts, controls)")
    )
    fun buildSignedEvidenceReport(
        @Suppress("UNUSED_PARAMETER") vault: VaultSnapshot,
        cryptoVault: SakCryptoVault,
        boundsPolicy: EvidenceBoundsPolicy,
        verdicts: List<FlowAnomalyVerdict>,
        controls: List<GovernanceControl>
    ): String = buildSignedEvidenceReport(cryptoVault, boundsPolicy, verdicts, controls)

    fun verifySignedEvidenceReport(
        reportText: String,
        cryptoVault: SakCryptoVault
    ): Boolean = EvidenceReportBuilder.verifySignedEvidenceReport(reportText, cryptoVault)

    fun verifyPortableReport(reportText: String): Boolean =
        EvidenceReportBuilder.verifyPortableReport(reportText)

    fun shareEvidenceReport(context: Context, reportText: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(
                Intent.EXTRA_SUBJECT,
                "SAKI ${SakProvenance.RELEASE_VERSION} Simulated Telemetry Report (HMAC-SHA256 + ECDSA P-256 Signed)"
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
