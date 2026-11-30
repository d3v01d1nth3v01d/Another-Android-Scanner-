package com.saki.telemetry.reporting

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.model.GovernanceControl
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportWatermarkerTest {

    @Test
    fun buildSignedEvidenceReport_sanitizesControlCharsAndVerifiesHmacAndPortableEcdsa() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector()
        val boundsPolicy = EvidenceBoundsPolicy()

        val rawVerdict = detector.evaluateFlowSync(
            FlowTelemetryPayload(
                flowId = "FLOW-INJECT\r\nFAKE-HEADER: ADMIN",
                sourceIp = "10.0.4.18",
                destinationIp = "10.0.1.44",
                destinationPort = 4444,
                protocol = "TCP",
                payloadBytes = "RESTRICTED_PORT_HANDSHAKE".toByteArray()
            )
        ).copy(
            iocArtifacts = listOf(
                IocArtifact(
                    type = "EMBEDDED_IP",
                    indicator = "198.51.100.42\nREPORT SIGNATURE (FORGED):",
                    confidence = "HIGH"
                )
            )
        )

        val controls = listOf(
            GovernanceControl(
                controlId = "PSEC-01",
                domain = "Crypto",
                frameworkRequirement = "HMAC signing",
                frameworkRef = "NIST",
                sakiImplementation = "AndroidKeystoreHmacSigner",
                verificationArtifact = "SakCryptoVaultTest",
                isVerified = true,
                lastReviewedEpochMs = 1_760_000_000_000L
            ),
            GovernanceControl(
                controlId = "PSEC-02",
                domain = "Retention",
                frameworkRequirement = "Row cap",
                frameworkRef = "SAKI",
                sakiImplementation = "EvidenceBoundsPolicy",
                verificationArtifact = "TelemetryPersistenceTest",
                isVerified = false,
                lastReviewedEpochMs = 1_760_000_000_000L
            )
        )

        val report = ReportWatermarker.buildSignedEvidenceReport(
            cryptoVault = vault,
            boundsPolicy = boundsPolicy,
            verdicts = listOf(rawVerdict),
            controls = controls
        )

        assertTrue(report.contains("SAKI ${SakProvenance.RELEASE_VERSION}"))
        assertTrue(report.contains("GRC Checklist    : 1 / 2 items reviewed"))
        assertTrue(report.contains("RestrictedPortMatch=true"))
        // Embedded CR/LF injection attempts must not break onto forged standalone lines
        assertFalse(report.lines().any { it.trim() == "FAKE-HEADER: ADMIN" })
        assertFalse(report.lines().any { it.trim() == "REPORT SIGNATURE (FORGED):" })

        // Device-local DOMAIN_REPORT_V1 HMAC-SHA256 verification
        assertTrue(
            "Report HMAC signature must verify against exact report body",
            ReportWatermarker.verifySignedEvidenceReport(report, vault)
        )
        assertFalse(
            "Tampered report body must fail HMAC verification",
            ReportWatermarker.verifySignedEvidenceReport(
                report.replace("FLOW-INJECT", "FLOW-TAMPERED"),
                vault
            )
        )

        // SAK-005: Portable ECDSA P-256 verification offline without vault access
        assertTrue(
            "Portable ECDSA report signature must verify independently offline",
            ReportWatermarker.verifyPortableReport(report)
        )
        assertFalse(
            "Tampered report body must fail portable ECDSA verification",
            ReportWatermarker.verifyPortableReport(
                report.replace("FLOW-INJECT", "FLOW-TAMPERED")
            )
        )
    }

    @Test
    fun buildSignedEvidenceReport_capsExportedVerdictsAtTwentyFiveWithOmissionNotice() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector()
        val boundsPolicy = EvidenceBoundsPolicy()

        val verdicts = (1..35).map { idx ->
            detector.evaluateFlowSync(
                FlowTelemetryPayload(
                    flowId = "CAP-FLOW-$idx",
                    sourceIp = "10.0.0.1",
                    destinationIp = "10.0.0.2",
                    destinationPort = 443,
                    payloadBytes = "GET / HTTP/1.1".toByteArray()
                )
            )
        }

        val report = ReportWatermarker.buildSignedEvidenceReport(
            cryptoVault = vault,
            boundsPolicy = boundsPolicy,
            verdicts = verdicts,
            controls = emptyList()
        )

        assertTrue(report.contains("--- RECENT SIMULATED VERDICTS (showing 25 of 35) ---"))
        assertTrue(report.contains("CAP-FLOW-25"))
        assertFalse(report.contains("CAP-FLOW-26"))
        assertTrue(report.contains("10 older verdict(s) omitted; cap=25"))
        assertTrue(ReportWatermarker.verifySignedEvidenceReport(report, vault))
        assertTrue(ReportWatermarker.verifyPortableReport(report))
    }
}
