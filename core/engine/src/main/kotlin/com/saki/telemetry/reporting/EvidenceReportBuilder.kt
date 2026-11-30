package com.saki.telemetry.reporting

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.PortableEcdsaVerifier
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
 * Pure-JVM deterministic plain-text evidence report builder authenticated with dual signatures:
 * 1. Device-local domain-separated `HMAC-SHA256` ([SakCryptoVault.DOMAIN_REPORT_V1]) constructed
 *    atomically with the active [VaultSnapshot] for local vault verification.
 * 2. Portable asymmetric `SHA256withECDSA` (NIST P-256) with embedded X.509 SPKI public key so
 *    external reviewers can independently verify exported reports offline (remediates SAK-005).
 */
object EvidenceReportBuilder {
    const val MAX_EXPORTED_VERDICTS: Int = 25
    const val SIGNATURE_SEPARATOR: String =
        "\n----------------------------------------------------------------\n"
    private const val FOOTER_DELIMITER: String =
        "\n----------------------------------------------------------------\nREPORT SIGNATURE ("
    private val REPORT_FOOTER_REGEX = Regex(
        "^([^/]+) / ([^)]+)\\):\\n([0-9a-fA-F]+)\\n" +
            "PORTABLE SIGNATURE \\(([^/]+) / ([^/]+) / ID=([^)]+)\\):\\n([A-Za-z0-9+/=]+)\\n" +
            "PORTABLE PUBLIC KEY \\(X\\.509 SPKI Base64\\):\\n([A-Za-z0-9+/=]+)\\n" +
            "----------------------------------------------------------------\\n$"
    )

    fun buildSignedEvidenceReport(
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
        val exportedVerdicts = verdicts.take(MAX_EXPORTED_VERDICTS)

        val (body, signedHmac, portableSig) = cryptoVault.signReportAtomicallyWithPortable { liveVault ->
            buildString {
                append("================================================================\n")
                append("SAKI ${SakProvenance.RELEASE_VERSION} — SIMULATED TELEMETRY REPORT\n")
                append("NOTICE: ALL FLOWS ARE SYNTHETIC / SIMULATED (NO LIVE CAPTURE)\n")
                append("VERIFICATION NOTE: HMAC-SHA256 IS DEVICE-LOCAL; ECDSA P-256 IS PORTABLE\n")
                append("================================================================\n")
                append("Telemetry Mode   : ${boundsPolicy.sanitizeForSingleLineExport(SakProvenance.TELEMETRY_MODE)}\n")
                append("Detector Engine  : ${boundsPolicy.sanitizeForSingleLineExport(SakProvenance.DETECTOR_ENGINE_ID)}\n")
                append("Generated At     : $generatedAt\n")
                append("Session State    : ${liveVault.authState.name} (KeyGen #${liveVault.keyGeneration})\n")
                append(
                    "Signing Key      : ${boundsPolicy.sanitizeForSingleLineExport(liveVault.keyAlias)} " +
                        "(ID=${boundsPolicy.sanitizeForSingleLineExport(liveVault.keyId)})\n"
                )
                append("Signing Backend  : ${boundsPolicy.sanitizeForSingleLineExport(liveVault.storageBackend)}\n")
                append("Security Posture : ${liveVault.securityPosture.name}\n")
                liveVault.degradedWarning?.let { warning ->
                    append("SECURITY WARNING : ${boundsPolicy.sanitizeForSingleLineExport(warning)}\n")
                }
                append("GRC Checklist    : $verifiedCount / ${controls.size} items reviewed\n")
                append("\n")
                append("--- RECENT SIMULATED VERDICTS (showing ${exportedVerdicts.size} of ${verdicts.size}) ---\n")
                exportedVerdicts.forEach { v ->
                    val safeFlowId = boundsPolicy.sanitizeForSingleLineExport(v.flowId)
                    val safeVector = boundsPolicy.sanitizeForSingleLineExport(v.primaryVector)
                    val safeSrc = boundsPolicy.sanitizeForSingleLineExport(v.sourceIp)
                    val safeDst = boundsPolicy.sanitizeForSingleLineExport(v.destinationIp)
                    val safeProto = boundsPolicy.sanitizeForSingleLineExport(v.protocol)
                    val modeTag = if (v.isSimulated) "SIM" else "CAP"
                    append(
                        "[$modeTag][${v.threatTier.nistCsfCode}] $safeFlowId | " +
                            "Score=${String.format(Locale.US, "%.2f", v.severityScore)} | " +
                            "Entropy=${String.format(Locale.US, "%.2f", v.shannonEntropy)}b/B | " +
                            "$safeSrc->$safeDst:${v.destinationPort}/$safeProto | " +
                            "RestrictedPortMatch=${v.hikariRestrictedPortMatch} | $safeVector\n"
                    )
                    v.iocArtifacts.forEach { ioc ->
                        val safeType = boundsPolicy.sanitizeForSingleLineExport(ioc.type)
                        val safeConfidence = boundsPolicy.sanitizeForSingleLineExport(ioc.confidence)
                        val safeIndicator = boundsPolicy.sanitizeForSingleLineExport(ioc.indicator)
                        append("   IOC[$safeType/$safeConfidence]: $safeIndicator\n")
                    }
                }
                if (verdicts.size > MAX_EXPORTED_VERDICTS) {
                    val omitted = verdicts.size - MAX_EXPORTED_VERDICTS
                    append("... ($omitted older verdict(s) omitted; cap=$MAX_EXPORTED_VERDICTS)\n")
                }
            }
        }

        return buildString {
            append(body)
            append(FOOTER_DELIMITER)
            append("${signedHmac.algorithm} / ${signedHmac.keyAlias}):\n")
            append("${signedHmac.signatureHex}\n")
            append("PORTABLE SIGNATURE (${portableSig.algorithm} / ${portableSig.keyAlias} / ID=${portableSig.keyId}):\n")
            append("${portableSig.signatureBase64}\n")
            append("PORTABLE PUBLIC KEY (X.509 SPKI Base64):\n")
            append("${portableSig.publicKeySpkiBase64}\n")
            append("----------------------------------------------------------------\n")
        }
    }

    @Deprecated(
        message = "VaultSnapshot is now captured atomically inside SakCryptoVault; drop the vault parameter.",
        replaceWith = ReplaceWith("buildSignedEvidenceReport(cryptoVault, boundsPolicy, verdicts, controls, nowEpochMs)")
    )
    fun buildSignedEvidenceReport(
        @Suppress("UNUSED_PARAMETER") vault: VaultSnapshot,
        cryptoVault: SakCryptoVault,
        boundsPolicy: EvidenceBoundsPolicy,
        verdicts: List<FlowAnomalyVerdict>,
        controls: List<GovernanceControl>,
        nowEpochMs: Long = System.currentTimeMillis()
    ): String = buildSignedEvidenceReport(
        cryptoVault = cryptoVault,
        boundsPolicy = boundsPolicy,
        verdicts = verdicts,
        controls = controls,
        nowEpochMs = nowEpochMs
    )

    /**
     * Verifies the device-local domain-separated `HMAC-SHA256` ([SakCryptoVault.DOMAIN_REPORT_V1])
     * signature over the exact report body using `lastIndexOf` footer delimiting.
     */
    fun verifySignedEvidenceReport(
        reportText: String,
        cryptoVault: SakCryptoVault
    ): Boolean {
        val splitIndex = reportText.lastIndexOf(FOOTER_DELIMITER)
        if (splitIndex <= 0) return false
        val body = reportText.substring(0, splitIndex)
        val footerRemainder = reportText.substring(splitIndex + FOOTER_DELIMITER.length)
        val match = REPORT_FOOTER_REGEX.matchEntire(footerRemainder) ?: return false
        val keyAlias = match.groupValues[2].trim()
        val signatureHex = match.groupValues[3].trim()
        return cryptoVault.verifyReport(
            body = body,
            signatureHex = signatureHex,
            keyAlias = keyAlias
        )
    }

    /**
     * Independently verifies an exported report's asymmetric `SHA256withECDSA` signature using
     * ONLY the report body and the embedded X.509 SPKI public key—zero access to private keys
     * or originating device required (remediates SAK-005).
     */
    fun verifyPortableReport(reportText: String): Boolean {
        val splitIndex = reportText.lastIndexOf(FOOTER_DELIMITER)
        if (splitIndex <= 0) return false
        val body = reportText.substring(0, splitIndex)
        val footerRemainder = reportText.substring(splitIndex + FOOTER_DELIMITER.length)
        val match = REPORT_FOOTER_REGEX.matchEntire(footerRemainder) ?: return false
        val signatureBase64 = match.groupValues[7].trim()
        val publicKeySpkiBase64 = match.groupValues[8].trim()
        return PortableEcdsaVerifier.verify(
            payload = body.toByteArray(Charsets.UTF_8),
            signatureBase64 = signatureBase64,
            publicKeySpkiBase64 = publicKeySpkiBase64
        )
    }
}
