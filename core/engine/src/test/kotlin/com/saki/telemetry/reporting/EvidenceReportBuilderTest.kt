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
    fun buildSignedEvidenceReport_sanitizesUntrustedLinesAndProducesVerifiableHmac() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector(vault)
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
            iocArtifacts = listOf(IocArtifact("TEST", "line1\nline2\u0007", "HIGH"))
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
            vault = vault.state.value,
            cryptoVault = vault,
            boundsPolicy = policy,
            verdicts = listOf(verdict),
            controls = controls,
            nowEpochMs = 1_760_000_000_000L
        )

        val splitMarker = "\n----------------------------------------------------------------\nREPORT SIGNATURE"
        val bodyEndIndex = report.indexOf(splitMarker)
        assertTrue("Expected report signature footer", bodyEndIndex > 0)
        val body = report.substring(0, bodyEndIndex)
        val lines = report.lines()
        val sigHeaderIndex = lines.indexOfFirst { it.startsWith("REPORT SIGNATURE (") }
        val signatureHex = lines[sigHeaderIndex + 1].trim()

        assertTrue(report.contains("NOTICE: ALL FLOWS ARE SYNTHETIC / SIMULATED"))
        assertFalse(body.contains("\r"))
        assertTrue(body.contains("FLOW-1  INJECTED HEADER"))
        assertTrue(body.contains("line1 line2\\u0007"))
        assertTrue(vault.verifyEvidence(body, signatureHex, vault.state.value.keyAlias))
    }
}
