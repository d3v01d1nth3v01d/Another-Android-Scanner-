package com.saki.telemetry.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class SqlGuardStats(
    val totalInspected: Long = 0L,
    val totalSanitizedOrBlocked: Long = 0L,
    val maxBytesAllowed: Int = SqlLexicalGuard.MAX_SQL_FIELD_BYTES,
    val lastBlockedReason: String? = null
)

data class SqlGuardResult(
    val safeValue: String,
    val wasModified: Boolean,
    val reason: String? = null
)

class SqlLexicalGuard {
    companion object {
        const val MAX_SQL_FIELD_BYTES: Int = 4096

        private val SUSPICIOUS_SQL_PATTERNS = listOf(
            Regex("(?i);\\s*(drop|delete|alter|truncate|attach|pragma)\\b"),
            Regex("(?i)\\bunion\\s+all\\s+select\\b"),
            Regex("(?i)--\\s*"),
            Regex("/\\*.*?\\*/")
        )
    }

    private val _stats = MutableStateFlow(SqlGuardStats())
    val stats: StateFlow<SqlGuardStats> = _stats.asStateFlow()

    fun guardForPersistence(raw: String): SqlGuardResult {
        var sanitized = raw.replace("\u0000", "")
        var modified = sanitized != raw
        var reason: String? = if (modified) "Stripped NUL byte" else null

        for (pattern in SUSPICIOUS_SQL_PATTERNS) {
            if (pattern.containsMatchIn(sanitized)) {
                sanitized = pattern.replace(sanitized, " [LEXICAL_GUARD_REDACTED] ")
                modified = true
                reason = "Neutralized SQL lexical sequence"
            }
        }

        val utf8Bytes = sanitized.toByteArray(Charsets.UTF_8)
        if (utf8Bytes.size > MAX_SQL_FIELD_BYTES) {
            sanitized = truncateUtf8(sanitized, MAX_SQL_FIELD_BYTES - 32) + "...[4096B_CAP]"
            modified = true
            reason = "Enforced 4096-byte lexical cap (${utf8Bytes.size}B)"
        }

        _stats.update { current ->
            current.copy(
                totalInspected = current.totalInspected + 1L,
                totalSanitizedOrBlocked = if (modified) {
                    current.totalSanitizedOrBlocked + 1L
                } else {
                    current.totalSanitizedOrBlocked
                },
                lastBlockedReason = reason ?: current.lastBlockedReason
            )
        }

        return SqlGuardResult(
            safeValue = sanitized,
            wasModified = modified,
            reason = reason
        )
    }

    private fun truncateUtf8(input: String, maxBytes: Int): String {
        val sb = StringBuilder()
        var currentBytes = 0
        for (ch in input) {
            val charBytes = ch.toString().toByteArray(Charsets.UTF_8).size
            if (currentBytes + charBytes > maxBytes) break
            sb.append(ch)
            currentBytes += charBytes
        }
        return sb.toString()
    }
}
