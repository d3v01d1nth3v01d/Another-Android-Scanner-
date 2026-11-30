package com.saki.telemetry.engine

import androidx.annotation.Keep
import com.saki.telemetry.core.SakProvenance
import kotlinx.serialization.Serializable
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

@Keep
@Serializable
enum class ThreatTier(val label: String, val nistCsfCode: String) {
    BASELINE("Simulated Baseline", "NIST-DE.CM-1"),
    ELEVATED("Elevated Heuristic", "NIST-DE.AE-2"),
    CRITICAL("Critical Heuristic", "NIST-RS.AN-3"),
    SENSOR_FAULT("Simulated Input Fault", "NIST-RS.MI-1")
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
    val isSimulated: Boolean = true,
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
            isSimulated == other.isSimulated &&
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
        result = 31 * result + isSimulated.hashCode()
        return result
    }
}

@Keep
@Serializable
data class FlowAnomalyVerdict(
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
    val hikariRestrictedPortMatch: Boolean,
    val sensorFaultDetected: Boolean,
    val isSimulated: Boolean = true,
    val validationWarnings: List<String> = emptyList(),
    val iocArtifacts: List<IocArtifact> = emptyList(),
    val evidenceSignature: String,
    val signingKeyAlias: String,
    val detectorEngineId: String = SakProvenance.DETECTOR_ENGINE_ID,
    val evaluatedAtEpochMs: Long = System.currentTimeMillis()
) {
    companion object {
        private const val CANONICAL_SCHEMA_VERSION = "SAKI-VERDICT-SCHEMA-V2"

        private fun DataOutputStream.writeLengthPrefixedUtf8(value: String) {
            val bytes = value.toByteArray(Charsets.UTF_8)
            writeInt(bytes.size)
            write(bytes)
        }

        private fun canonicalFloatBits(value: Float): Int = when {
            value.isNaN() -> Float.NaN.toBits()
            value == 0.0f -> 0
            else -> value.toRawBits()
        }
    }

    /**
     * Length-prefixed binary representation covering every security-relevant field of this
     * verdict (including narrative explanation, warnings, IOC artifacts, and signing key alias).
     */
    fun canonicalSigningBytes(keyAliasOverride: String = signingKeyAlias): ByteArray {
        val baos = ByteArrayOutputStream(512)
        DataOutputStream(baos).use { out ->
            out.writeLengthPrefixedUtf8(CANONICAL_SCHEMA_VERSION)
            out.writeLengthPrefixedUtf8(detectorEngineId)
            out.writeLengthPrefixedUtf8(keyAliasOverride)
            out.writeByte(if (isSimulated) 1 else 0)
            out.writeLengthPrefixedUtf8(flowId)
            out.writeLengthPrefixedUtf8(sourceIp)
            out.writeLengthPrefixedUtf8(destinationIp)
            out.writeInt(destinationPort)
            out.writeLengthPrefixedUtf8(protocol)
            out.writeLengthPrefixedUtf8(threatTier.name)
            out.writeInt(canonicalFloatBits(severityScore))
            out.writeInt(canonicalFloatBits(shannonEntropy))
            out.writeLengthPrefixedUtf8(primaryVector)
            out.writeLengthPrefixedUtf8(explanation)
            out.writeByte(if (hikariRestrictedPortMatch) 1 else 0)
            out.writeByte(if (sensorFaultDetected) 1 else 0)
            out.writeLong(evaluatedAtEpochMs)

            out.writeInt(validationWarnings.size)
            for (warning in validationWarnings) {
                out.writeLengthPrefixedUtf8(warning)
            }

            out.writeInt(iocArtifacts.size)
            for (ioc in iocArtifacts) {
                out.writeLengthPrefixedUtf8(ioc.type)
                out.writeLengthPrefixedUtf8(ioc.indicator)
                out.writeLengthPrefixedUtf8(ioc.confidence)
            }
            out.flush()
        }
        return baos.toByteArray()
    }
}

@Keep
enum class AuditWorkloadSize(val count: Int, val label: String) {
    ONE_K(1_000, "1K Flows"),
    TEN_K(10_000, "10K Flows"),
    HUNDRED_K(100_000, "100K Flows");

    companion object {
        fun fromCount(count: Int): AuditWorkloadSize? = entries.firstOrNull { it.count == count }
    }
}

@Keep
data class AuditProgressState(
    val isRunning: Boolean = false,
    val workStateLabel: String = "IDLE",
    val selectedWorkload: AuditWorkloadSize = AuditWorkloadSize.ONE_K,
    val processedCount: Int = 0,
    val totalCount: Int = 0,
    val baselineCount: Int = 0,
    val baselinePassed: Int = 0,
    val elevatedCount: Int = 0,
    val elevatedPassed: Int = 0,
    val criticalCount: Int = 0,
    val criticalPassed: Int = 0,
    val faultCount: Int = 0,
    val faultPassed: Int = 0,
    val flowsPerSecond: Long = 0L,
    val durationMs: Long = 0L,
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
            faultCount == faultPassed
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
