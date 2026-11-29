package com.saki.telemetry.reporting

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.data.GovernanceControlEntity
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.IocArtifact
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportWatermarkerTest {

    @Test
    fun buildSignedEvidenceReport_sanitizesControlCharsAndProducesVerifiableHmac() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector(vault)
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
            GovernanceControlEntity(
                controlId = "PSEC-01",
                domain = "Crypto",
                frameworkRequirement = "HMAC signing",
                frameworkRef = "NIST",
                sakiImplementation = "AndroidKeystoreHmacSigner",
                verificationArtifact = "SakCryptoVaultTest",
                isVerified = true,
                lastReviewedEpochMs = 1_760_000_000_000L
            ),
            GovernanceControlEntity(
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
            vault = vault.state.value,
            cryptoVault = vault,
            boundsPolicy = boundsPolicy,
            verdicts = listOf(rawVerdict),
            controls = controls
        )

        assertTrue(report.contains("SAKI ${SakProvenance.RELEASE_VERSION}"))
        assertTrue(report.contains("GRC Checklist    : 1 / 2 items reviewed"))
        // Embedded CR/LF injection attempts must not break onto forged standalone lines
        assertFalse(report.lines().any { it.trim() == "FAKE-HEADER: ADMIN" })
        assertFalse(report.lines().any { it.trim() == "REPORT SIGNATURE (FORGED):" })

        // Extract exact body and signature footer and verify cryptographic authenticity
        val separator = "\n----------------------------------------------------------------\n"
        val footerStart = report.indexOf(separator)
        assertTrue("Expected signature footer separator", footerStart > 0)
        val signedBody = report.substring(0, footerStart)
        val footerLines = report.substring(footerStart + separator.length).lines()
        val sigHeader = footerLines[0]
        val signatureHex = footerLines[1].trim()

        assertTrue(sigHeader.contains(vault.state.value.keyAlias))
        assertTrue(
            "Report HMAC signature must verify against exact report body",
            vault.verifyEvidence(signedBody, signatureHex, vault.state.value.keyAlias)
        )
        assertFalse(
            "Tampered report body must fail HMAC verification",
            vault.verifyEvidence("$signedBody\nTAMPERED", signatureHex, vault.state.value.keyAlias)
        )
    }

    @Test
    fun buildSignedEvidenceReport_capsExportedVerdictsAtTwentyFive() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector(vault)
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
            vault = vault.state.value,
            cryptoVault = vault,
            boundsPolicy = boundsPolicy,
            verdicts = verdicts,
            controls = emptyList()
        )

        assertTrue(report.contains("--- RECENT SIMULATED VERDICTS (35) ---"))
        assertTrue(report.contains("CAP-FLOW-25"))
        assertFalse(report.contains("CAP-FLOW-26"))
    }
}
