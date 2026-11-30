package com.saki.telemetry.core

import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.engine.IocArtifact
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.Locale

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
 * Enforces deterministic storage size bounds prior to signing and persistence without
 * mutating or rewriting SQL-like tokens.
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
        const val DEFAULT_RETENTION_MAX_AGE_MS: Long = 7L * 24L * 60L * 60L * 1000L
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
     * Applies all text and IOC size limits before cryptographic signing so persisted
     * Room records match the signed canonical bytes verbatim on read-back.
     */
    fun boundVerdictForStorage(verdict: FlowAnomalyVerdict): FlowAnomalyVerdict {
        val boundedIocs = boundIocArtifacts(
            verdict.iocArtifacts.map { ioc ->
                IocArtifact(
                    type = boundTextForStorage(ioc.type).value,
                    indicator = boundTextForStorage(ioc.indicator).value,
                    confidence = boundTextForStorage(ioc.confidence).value
                )
            }
        )
        return verdict.copy(
            flowId = boundTextForStorage(verdict.flowId).value,
            sourceIp = boundTextForStorage(verdict.sourceIp).value,
            destinationIp = boundTextForStorage(verdict.destinationIp).value,
            protocol = boundTextForStorage(verdict.protocol).value,
            primaryVector = boundTextForStorage(verdict.primaryVector).value,
            explanation = boundTextForStorage(verdict.explanation).value,
            validationWarnings = verdict.validationWarnings.map { boundTextForStorage(it).value },
            iocArtifacts = boundedIocs
        )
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
     * Returns the longest prefix of [artifacts] whose JSON serialization fits within
     * [maxIocJsonBytes], using binary search in O(N log N) worst case.
     */
    fun boundIocArtifacts(artifacts: List<IocArtifact>): List<IocArtifact> {
        if (artifacts.isEmpty()) return emptyList()
        val fullSize = json.encodeToString(artifacts).toByteArray(Charsets.UTF_8).size
        if (fullSize <= maxIocJsonBytes) return artifacts

        var lo = 1
        var hi = artifacts.size - 1
        var best = 0
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val size = json.encodeToString(artifacts.take(mid)).toByteArray(Charsets.UTF_8).size
            if (size <= maxIocJsonBytes) {
                best = mid
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }

        _stats.update { current ->
            current.copy(
                totalFieldsTruncated = current.totalFieldsTruncated + 1L,
                lastEvent = "Capped IOC list from ${artifacts.size} to $best items within ${maxIocJsonBytes}B"
            )
        }
        return if (best == 0) emptyList() else artifacts.take(best)
    }

    /**
     * Serializes IOC artifacts into valid JSON strictly within [maxIocJsonBytes].
     */
    fun encodeBoundedIocJson(artifacts: List<IocArtifact>): String {
        val bounded = boundIocArtifacts(artifacts)
        return if (bounded.isEmpty()) "[]" else json.encodeToString(bounded)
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
     * Neutralizes ASCII/C1 control characters, Unicode line/paragraph separators, and
     * BiDi override characters when rendering untrusted strings into single-line exports.
     */
    fun sanitizeForSingleLineExport(value: String): String {
        val sb = StringBuilder(value.length)
        for (ch in value) {
            val code = ch.code
            when {
                ch == '\r' || ch == '\n' || ch == '\t' ||
                    code == 0x0085 || code == 0x2028 || code == 0x2029 -> sb.append(' ')
                code < 0x20 || code == 0x7F || code in 0x0080..0x009F ||
                    code == 0x061C || code == 0x200E || code == 0x200F ||
                    code in 0x202A..0x202E || code in 0x2066..0x2069 ->
                    sb.append(String.format(Locale.US, "\\u%04x", code))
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
