package com.saki.telemetry.core

import com.saki.telemetry.engine.IocArtifact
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
    fun sanitizeForSingleLineExport_neutralizesNewlinesAndControlChars() {
        val policy = EvidenceBoundsPolicy()
        val unsafe = "FLOW-1\r\nFAKE HEADER\t\u0007"
        val clean = policy.sanitizeForSingleLineExport(unsafe)

        assertFalse(clean.contains('\r'))
        assertFalse(clean.contains('\n'))
        assertTrue(clean.contains("\\u0007"))
    }
}
