package com.saki.telemetry.reporting

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.model.GovernanceControl
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EvidenceReportBuilderTest {

    @Test
    fun buildSignedEvidenceReport_sanitizesUntrustedLinesAndVerifiesDualHmacAndPortableEcdsa() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector()
        val policy = EvidenceBoundsPolicy()

        val verdict = detector.evaluateFlowSync(
            FlowTelemetryPayload(
                flowId = "FLOW-1\r\nINJECTED HEADER",
                sourceIp = "10.0.0.1",
                destinationIp = "10.0.0.2",
                destinationPort = 4444,
                payloadBytes = "test".toByteArray(),
                timestampEpochMs = 1_760_000_000_000L
            )
        ).copy(
            iocArtifacts = listOf(IocArtifact("TEST", "line1\nline2\u0007\u202Ertl", "HIGH"))
        )

        val controls = listOf(
            GovernanceControl(
                controlId = "PSEC-01",
                domain = "Detection",
                frameworkRequirement = "Determinism",
                frameworkRef = "PurpleSec",
                sakiImplementation = "HeuristicFlowDetector",
                verificationArtifact = "Unit tests",
                isVerified = true,
                lastReviewedEpochMs = 1_760_000_000_000L
            )
        )

        val report = EvidenceReportBuilder.buildSignedEvidenceReport(
            cryptoVault = vault,
            boundsPolicy = policy,
            verdicts = listOf(verdict),
            controls = controls,
            nowEpochMs = 1_760_000_000_000L
        )

        assertTrue(report.contains("NOTICE: ALL FLOWS ARE SYNTHETIC / SIMULATED"))
        assertTrue(report.contains("RestrictedPortMatch=true"))
        assertFalse(report.contains("\r"))
        assertTrue(report.contains("FLOW-1  INJECTED HEADER"))
        assertTrue(report.contains("line1 line2\\u0007\\u202ertl"))

        // Device-local DOMAIN_REPORT_V1 HMAC-SHA256 verification
        assertTrue(EvidenceReportBuilder.verifySignedEvidenceReport(report, vault))
        assertFalse(EvidenceReportBuilder.verifySignedEvidenceReport(report.replace("FLOW-1", "FLOW-9"), vault))

        // SAK-005: Independent offline ECDSA P-256 verification (zero vault / private key required)
        assertTrue(EvidenceReportBuilder.verifyPortableReport(report))
        assertFalse(EvidenceReportBuilder.verifyPortableReport(report.replace("FLOW-1", "FLOW-9")))
        assertFalse(EvidenceReportBuilder.verifyPortableReport("UNSIGNED REPORT"))
    }
}
