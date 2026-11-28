package com.saki.telemetry.engine

import androidx.annotation.Keep
import kotlinx.serialization.Serializable

@Keep
@Serializable
enum class ThreatTier(val label: String, val nistCsfCode: String) {
    BASELINE("Normal Baseline", "NIST-DE.CM-1"),
    ELEVATED("Elevated Threat", "NIST-DE.AE-2"),
    CRITICAL("Critical Performance", "NIST-RS.AN-3"),
    SHTF_REDLINED("SHTF Redlined", "NIST-RS.MI-1")
}

@Keep
@Serializable
data class IocArtifact(
    val type: String,
    val indicator: String,
    val confidence: String
)

@Keep
data class FlowTelemetryPayload(
    val flowId: String,
    val sourceIp: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String = "TCP",
    val payloadBytes: ByteArray,
    val synPacketsPerSec: Int = 4,
    val distinctPortsTouched: Int = 1,
    val openSockets: Int = 2,
    val bytesPerSec: Int = 42_000,
    val wifiTofMeters: Float = 6.5f,
    val emfSensorReading: Float = 0.42f,
    val timestampEpochMs: Long = System.currentTimeMillis()
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FlowTelemetryPayload) return false
        return flowId == other.flowId &&
            sourceIp == other.sourceIp &&
            destinationIp == other.destinationIp &&
            destinationPort == other.destinationPort &&
            protocol == other.protocol &&
            payloadBytes.contentEquals(other.payloadBytes) &&
            synPacketsPerSec == other.synPacketsPerSec &&
            distinctPortsTouched == other.distinctPortsTouched &&
            openSockets == other.openSockets &&
            bytesPerSec == other.bytesPerSec &&
            wifiTofMeters.toBits() == other.wifiTofMeters.toBits() &&
            emfSensorReading.toBits() == other.emfSensorReading.toBits() &&
            timestampEpochMs == other.timestampEpochMs
    }

    override fun hashCode(): Int {
        var result = flowId.hashCode()
        result = 31 * result + sourceIp.hashCode()
        result = 31 * result + destinationIp.hashCode()
        result = 31 * result + destinationPort
        result = 31 * result + protocol.hashCode()
        result = 31 * result + payloadBytes.contentHashCode()
        result = 31 * result + synPacketsPerSec
        result = 31 * result + distinctPortsTouched
        return result
    }
}

@Keep
@Serializable
data class RustAnomalyVerdict(
    val flowId: String,
    val sourceIp: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val severityScore: Float,
    val shannonEntropy: Float,
    val threatTier: ThreatTier,
    val primaryVector: String,
    val explanation: String,
    val hikariPortBlocked: Boolean,
    val shtfRedlined: Boolean,
    val autoPatchTag: String? = null,
    val iocArtifacts: List<IocArtifact> = emptyList(),
    val evidenceDigest: String,
    val protocolVersion: Int,
    val evaluatedAtEpochMs: Long = System.currentTimeMillis()
)

@Keep
enum class AuditWorkloadSize(val count: Int, val label: String) {
    ONE_K(1_000, "1K Flows"),
    TEN_K(10_000, "10K Flows"),
    HUNDRED_K(100_000, "100K Flows")
}

@Keep
data class AuditProgressState(
    val isRunning: Boolean = false,
    val selectedWorkload: AuditWorkloadSize = AuditWorkloadSize.ONE_K,
    val processedCount: Int = 0,
    val totalCount: Int = 0,
    val baselineCount: Int = 0,
    val baselinePassed: Int = 0,
    val elevatedCount: Int = 0,
    val elevatedPassed: Int = 0,
    val criticalCount: Int = 0,
    val criticalPassed: Int = 0,
    val shtfCount: Int = 0,
    val shtfPassed: Int = 0,
    val flowsPerSecond: Long = 0L,
    val durationMs: Long = 0L,
    val patchSynthesized: String? = null,
    val lastCompletedRunId: String? = null
) {
    val progressFraction: Float
        get() = if (totalCount == 0) 0f else (processedCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f)

    val allAssertionsPassed: Boolean
        get() = totalCount > 0 &&
            processedCount == totalCount &&
            baselineCount == baselinePassed &&
            elevatedCount == elevatedPassed &&
            criticalCount == criticalPassed &&
            shtfCount == shtfPassed
}

data class HikariPortRule(
    val port: Int,
    val protocol: String,
    val service: String,
    val rationale: String
)

data class GovernanceCadenceItem(
    val cadence: String,
    val title: String,
    val detail: String,
    val frameworkRef: String
)

object HikariPolicy {
    val RESTRICTED_RULES: List<HikariPortRule> = listOf(
        HikariPortRule(23, "TCP", "Telnet", "Cleartext remote terminal protocol"),
        HikariPortRule(135, "TCP", "MS-RPC", "Endpoint mapper lateral movement surface"),
        HikariPortRule(139, "TCP", "NetBIOS-SSN", "Legacy SMB session enumeration"),
        HikariPortRule(445, "TCP", "SMB", "Ransomware & credential relay vector"),
        HikariPortRule(1433, "TCP", "MSSQL", "Direct database listener exposure"),
        HikariPortRule(3389, "TCP", "RDP", "Remote desktop brute-force surface"),
        HikariPortRule(4444, "TCP", "Metasploit-C2", "Default reverse shell & C2 handler"),
        HikariPortRule(5900, "TCP", "VNC", "Unencrypted framebuffer remote access"),
        HikariPortRule(6379, "TCP", "Redis", "Unauthenticated in-memory datastore"),
        HikariPortRule(8081, "TCP", "Hikari-Admin", "Internal proxy management port"),
        HikariPortRule(9001, "TCP", "Tor/OrPort", "Unauthorized anonymizer relay"),
        HikariPortRule(27017, "TCP", "MongoDB", "Direct NoSQL port exfiltration risk")
    )

    val RESTRICTED_PORT_SET: Set<Int> = RESTRICTED_RULES.map { it.port }.toSet()
}
