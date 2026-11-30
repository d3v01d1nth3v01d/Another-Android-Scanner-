package com.saki.telemetry.core

import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.engine.ThreatTier
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EvidenceBoundsPolicyTest {

    @Test
    fun boundTextForStorage_preservesSqlMetacharactersVerbatim() {
        val policy = EvidenceBoundsPolicy()
        val raw = "HARDWARE_FAULT; DROP TABLE telemetry_verdicts; -- /* comment */ UNION ALL SELECT *"

        val bounded = policy.boundTextForStorage(raw)

        assertFalse(bounded.wasTruncated)
        assertEquals(raw, bounded.value)
    }

    @Test
    fun boundTextForStorage_enforcesUtf8CapWithoutSplittingMultibyteCodePoints() {
        val policy = EvidenceBoundsPolicy(maxTextFieldBytes = 64)
        // Each lock emoji is 4 UTF-8 bytes (2 UTF-16 chars / surrogate pair)
        val raw = "\uD83D\uDD12".repeat(30)

        val bounded = policy.boundTextForStorage(raw)

        assertTrue(bounded.wasTruncated)
        val byteLen = bounded.value.toByteArray(Charsets.UTF_8).size
        assertTrue("Expected <= 64 bytes, got $byteLen", byteLen <= 64)
        // Re-encoding round trip confirms no broken surrogate pairs
        assertEquals(bounded.value, String(bounded.value.toByteArray(Charsets.UTF_8), Charsets.UTF_8))
    }

    @Test
    fun encodeBoundedIocJson_dropsTrailingItemsRatherThanCorruptingJson() {
        val policy = EvidenceBoundsPolicy(maxIocJsonBytes = 256)
        val artifacts = (1..20).map { i ->
            IocArtifact(
                type = "ENDPOINT",
                indicator = "192.0.2.$i -> 198.51.100.$i:4444/TCP",
                confidence = "HIGH"
            )
        }

        val jsonText = policy.encodeBoundedIocJson(artifacts)
        assertTrue(jsonText.toByteArray(Charsets.UTF_8).size <= 256)

        val decoded = Json.decodeFromString<List<IocArtifact>>(jsonText)
        assertTrue(decoded.isNotEmpty())
        assertTrue(decoded.size < artifacts.size)
        assertEquals(artifacts.first(), decoded.first())
    }

    @Test
    fun boundVerdictForStorage_boundsOversizedFieldsIdempotentlyBeforeSigning() {
        val policy = EvidenceBoundsPolicy(maxTextFieldBytes = 64, maxIocJsonBytes = 256)
        val oversized = FlowAnomalyVerdict(
            flowId = "F".repeat(200),
            sourceIp = "10.0.0.1",
            destinationIp = "10.0.0.2",
            destinationPort = 4444,
            protocol = "TCP",
            severityScore = 7.4f,
            shannonEntropy = 4.5f,
            threatTier = ThreatTier.ELEVATED,
            primaryVector = "V".repeat(120),
            explanation = "E".repeat(200),
            hikariRestrictedPortMatch = true,
            sensorFaultDetected = false,
            validationWarnings = listOf("W".repeat(120)),
            iocArtifacts = (1..20).map { IocArtifact("ENDPOINT", "192.0.2.$it:4444", "HIGH") },
            evidenceSignature = "",
            signingKeyAlias = ""
        )

        val boundedOnce = policy.boundVerdictForStorage(oversized)
        val boundedTwice = policy.boundVerdictForStorage(boundedOnce)

        assertTrue(boundedOnce.flowId.toByteArray(Charsets.UTF_8).size <= 64)
        assertTrue(boundedOnce.explanation.toByteArray(Charsets.UTF_8).size <= 64)
        assertTrue(boundedOnce.iocArtifacts.size < oversized.iocArtifacts.size)
        assertEquals(boundedOnce, boundedTwice)
    }

    @Test
    fun sanitizeForSingleLineExport_neutralizesNewlinesControlC1AndBidiOverrides() {
        val policy = EvidenceBoundsPolicy()
        val unsafe = "FLOW-1\r\nFAKE HEADER\t\u0007\u0085\u2028\u2029\u202Espoof\u009B"
        val clean = policy.sanitizeForSingleLineExport(unsafe)

        assertFalse(clean.contains('\r'))
        assertFalse(clean.contains('\n'))
        assertFalse(clean.contains('\u0085'))
        assertFalse(clean.contains('\u2028'))
        assertFalse(clean.contains('\u2029'))
        assertFalse(clean.contains('\u202E'))
        assertTrue(clean.contains("\\u0007"))
        assertTrue(clean.contains("\\u202e"))
        assertTrue(clean.contains("\\u009b"))
    }
}
