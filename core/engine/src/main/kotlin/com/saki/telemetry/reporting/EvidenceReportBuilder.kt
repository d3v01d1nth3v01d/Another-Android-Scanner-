package com.saki.telemetry.reporting

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.model.GovernanceControl
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Pure-JVM deterministic plain-text evidence report builder authenticated with
 * keyed HMAC-SHA256 via [SakCryptoVault].
 */
object EvidenceReportBuilder {
    fun buildSignedEvidenceReport(
        vault: VaultSnapshot,
        cryptoVault: SakCryptoVault,
        boundsPolicy: EvidenceBoundsPolicy,
        verdicts: List<FlowAnomalyVerdict>,
        controls: List<GovernanceControl>,
        nowEpochMs: Long = System.currentTimeMillis()
    ): String {
        val formatter = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val generatedAt = formatter.format(Date(nowEpochMs))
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
}
