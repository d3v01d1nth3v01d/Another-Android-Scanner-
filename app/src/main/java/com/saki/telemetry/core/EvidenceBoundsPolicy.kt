package com.saki.telemetry.core

import com.saki.telemetry.engine.IocArtifact
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

data class PersistenceBoundsStats(
    val totalFieldsChecked: Long = 0L,
    val totalFieldsTruncated: Long = 0L,
    val totalRowsPruned: Long = 0L,
    val maxTextFieldBytes: Int = EvidenceBoundsPolicy.MAX_TEXT_FIELD_BYTES,
    val maxRetainedVerdicts: Int = EvidenceBoundsPolicy.DEFAULT_MAX_VERDICT_ROWS,
    val lastEvent: String? = null
)

data class BoundedFieldResult(
    val value: String,
    val wasTruncated: Boolean,
    val originalByteLength: Int
)

/**
 * Enforces deterministic storage size bounds without mutating or rewriting SQL-like tokens.
 *
 * SQL-injection protection is handled by Room's bound parameterized queries rather than
 * lexical string rewriting, preserving raw forensic/simulated evidence verbatim up to the
 * configured byte budget.
 */
class EvidenceBoundsPolicy(
    private val maxTextFieldBytes: Int = MAX_TEXT_FIELD_BYTES,
    private val maxIocJsonBytes: Int = MAX_IOC_JSON_BYTES,
    maxRetainedVerdicts: Int = DEFAULT_MAX_VERDICT_ROWS,
    val retentionMaxAgeMs: Long = DEFAULT_RETENTION_MAX_AGE_MS,
    val maxRetainedSimulationRuns: Int = DEFAULT_MAX_SIMULATION_RUNS
) {
    companion object {
        const val MAX_TEXT_FIELD_BYTES: Int = 4096
        const val MAX_IOC_JSON_BYTES: Int = 16_384
        const val MIN_RETAINED_VERDICTS: Int = 50
        const val DEFAULT_MAX_VERDICT_ROWS: Int = 500
        const val MAX_RETAINED_VERDICTS: Int = 2_000
        const val DEFAULT_MAX_SIMULATION_RUNS: Int = 50
        const val DEFAULT_RETENTION_MAX_AGE_MS: Long = 7L * 24L * 60L * 60L * 1000L // 7 days
        private const val TRUNCATION_SUFFIX = "...[TRUNCATED]"
    }

    @Volatile
    private var _maxRetainedVerdicts: Int = maxRetainedVerdicts

    val maxRetainedVerdicts: Int
        get() = _maxRetainedVerdicts

    private val json = Json { ignoreUnknownKeys = true }

    private val _stats = MutableStateFlow(
        PersistenceBoundsStats(
            maxTextFieldBytes = maxTextFieldBytes,
            maxRetainedVerdicts = _maxRetainedVerdicts
        )
    )
    val stats: StateFlow<PersistenceBoundsStats> = _stats.asStateFlow()

    fun updateMaxRetainedVerdicts(maxRows: Int) {
        val clamped = maxRows.coerceIn(MIN_RETAINED_VERDICTS, MAX_RETAINED_VERDICTS)
        _maxRetainedVerdicts = clamped
        _stats.update { current ->
            current.copy(maxRetainedVerdicts = clamped)
        }
    }

    /**
     * Preserves evidence content verbatim up to [maxTextFieldBytes] UTF-8 bytes without
     * splitting multi-byte Unicode code points or rewriting SQL keywords.
     */
    fun boundTextForStorage(raw: String): BoundedFieldResult {
        val utf8Size = raw.toByteArray(Charsets.UTF_8).size
        val result = if (utf8Size <= maxTextFieldBytes) {
            BoundedFieldResult(
                value = raw,
                wasTruncated = false,
                originalByteLength = utf8Size
            )
        } else {
            val suffixBytes = TRUNCATION_SUFFIX.toByteArray(Charsets.UTF_8).size
            val budget = (maxTextFieldBytes - suffixBytes).coerceAtLeast(0)
            val truncated = truncateUtf8Safe(raw, budget) + if (budget > 0) TRUNCATION_SUFFIX else ""
            BoundedFieldResult(
                value = truncated,
                wasTruncated = true,
                originalByteLength = utf8Size
            )
        }

        _stats.update { current ->
            current.copy(
                totalFieldsChecked = current.totalFieldsChecked + 1L,
                totalFieldsTruncated = if (result.wasTruncated) {
                    current.totalFieldsTruncated + 1L
                } else {
                    current.totalFieldsTruncated
                },
                lastEvent = if (result.wasTruncated) {
                    "Truncated field from ${utf8Size}B to <=${maxTextFieldBytes}B"
                } else {
                    current.lastEvent
                }
            )
        }
        return result
    }

    /**
     * Serializes IOC artifacts into valid JSON strictly within [maxIocJsonBytes] by dropping
     * trailing items if necessary rather than slicing the JSON string mid-token.
     */
    fun encodeBoundedIocJson(artifacts: List<IocArtifact>): String {
        if (artifacts.isEmpty()) return "[]"
        var count = artifacts.size
        while (count > 0) {
            val candidate = json.encodeToString(artifacts.take(count))
            if (candidate.toByteArray(Charsets.UTF_8).size <= maxIocJsonBytes) {
                if (count < artifacts.size) {
                    _stats.update { current ->
                        current.copy(
                            totalFieldsTruncated = current.totalFieldsTruncated + 1L,
                            lastEvent = "Capped IOC list from ${artifacts.size} to $count items within ${maxIocJsonBytes}B"
                        )
                    }
                }
                return candidate
            }
            count--
        }
        return "[]"
    }

    fun recordRowsPruned(prunedCount: Int) {
        if (prunedCount <= 0) return
        _stats.update { current ->
            current.copy(
                totalRowsPruned = current.totalRowsPruned + prunedCount.toLong(),
                lastEvent = "Retention policy pruned $prunedCount expired/excess row(s)"
            )
        }
    }

    /**
     * Escapes control characters and line breaks when rendering untrusted strings into
     * single-line plain-text report entries.
     */
    fun sanitizeForSingleLineExport(value: String): String {
        val sb = StringBuilder(value.length)
        for (ch in value) {
            when {
                ch == '\r' || ch == '\n' || ch == '\t' -> sb.append(' ')
                ch.code < 0x20 || ch.code == 0x7F -> sb.append("\\u%04x".format(java.util.Locale.US, ch.code))
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun truncateUtf8Safe(input: String, maxBytes: Int): String {
        if (maxBytes <= 0 || input.isEmpty()) return ""
        val sb = StringBuilder()
        var usedBytes = 0
        var i = 0
        while (i < input.length) {
            val codePoint = input.codePointAt(i)
            val charCount = Character.charCount(codePoint)
            val cpBytes = when {
                codePoint <= 0x7F -> 1
                codePoint <= 0x7FF -> 2
                codePoint <= 0xFFFF -> 3
                else -> 4
            }
            if (usedBytes + cpBytes > maxBytes) break
            sb.appendCodePoint(codePoint)
            usedBytes += cpBytes
            i += charCount
        }
        return sb.toString()
    }
}
