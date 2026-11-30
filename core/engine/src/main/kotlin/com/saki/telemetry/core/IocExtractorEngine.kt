package com.saki.telemetry.core

import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.IocArtifact
import java.util.Locale

/**
 * Extracts bounded indicator artifacts from high-severity simulated flow verdicts.
 */
class IocExtractorEngine {
    companion object {
        const val MAX_IOC_PAYLOAD_BYTES: Int = 65_536 // 64 KB inspection cap
        const val IOC_TRIGGER_SEVERITY: Float = 7.0f

        private val GADGET_REGEX = Regex(
            "(?i)(\\$\\{jndi:[^\\s}]+\\}|rO0AB[A-Za-z0-9+/=]{4,}|aced0005|ObjectInputStream|Runtime\\.getRuntime)"
        )
        private val IPV4_CANDIDATE_REGEX = Regex("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
    }

    fun extractIfEligible(
        payload: FlowTelemetryPayload,
        verdict: FlowAnomalyVerdict
    ): List<IocArtifact> {
        if (verdict.severityScore < IOC_TRIGGER_SEVERITY && !verdict.sensorFaultDetected) {
            return emptyList()
        }

        val cappedBytes = if (payload.payloadBytes.size > MAX_IOC_PAYLOAD_BYTES) {
            payload.payloadBytes.copyOf(MAX_IOC_PAYLOAD_BYTES)
        } else {
            payload.payloadBytes
        }
        val cappedText = String(cappedBytes, Charsets.UTF_8)
        val findings = mutableListOf<IocArtifact>()

        findings.add(
            IocArtifact(
                type = "ENDPOINT",
                indicator = "${verdict.sourceIp} -> ${verdict.destinationIp}:${verdict.destinationPort}/${verdict.protocol}",
                confidence = if (verdict.severityScore >= 8.5f) "HIGH" else "MEDIUM"
            )
        )

        if (verdict.hikariRestrictedPortMatch) {
            findings.add(
                IocArtifact(
                    type = "HIKARI_PORT",
                    indicator = "Policy-restricted port match ${verdict.destinationPort} (${verdict.protocol})",
                    confidence = "HIGH"
                )
            )
        }

        GADGET_REGEX.findAll(cappedText).take(3).forEach { match ->
            findings.add(
                IocArtifact(
                    type = "DESER_GADGET",
                    indicator = match.value.take(64),
                    confidence = "HIGH"
                )
            )
        }

        IPV4_CANDIDATE_REGEX.findAll(cappedText)
            .filter { match -> isValidIpv4Match(match) }
            .map { it.value }
            .distinct()
            .filter { it != verdict.sourceIp && it != verdict.destinationIp }
            .take(2)
            .forEach { embeddedIp ->
                findings.add(
                    IocArtifact(
                        type = "EMBEDDED_IP",
                        indicator = embeddedIp,
                        confidence = "MEDIUM"
                    )
                )
            }

        if (verdict.sensorFaultDetected) {
            findings.add(
                IocArtifact(
                    type = "SIMULATED_SENSOR_FAULT",
                    indicator = "Malformed/non-finite simulated sensor input (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters})",
                    confidence = "SIMULATED"
                )
            )
        } else if (payload.synPacketsPerSec >= 800) {
            findings.add(
                IocArtifact(
                    type = "SYN_FLOOD",
                    indicator = "${payload.synPacketsPerSec} SYN/s simulated burst",
                    confidence = "HIGH"
                )
            )
        } else if (payload.wifiTofMeters.isFinite() && payload.wifiTofMeters > 120f) {
            findings.add(
                IocArtifact(
                    type = "WIFI_TOF",
                    indicator = String.format(Locale.US, "Simulated TOF anomaly %.1fm", payload.wifiTofMeters),
                    confidence = "MEDIUM"
                )
            )
        }

        if (verdict.primaryVector.contains("Command Injection")) {
            findings.add(
                IocArtifact(
                    type = "RCE_COMMAND",
                    indicator = "Shell command execution indicator in payload",
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("SQL Injection")) {
            findings.add(
                IocArtifact(
                    type = "SQLI_SYNTAX",
                    indicator = "SQL injection tautology/enumeration syntax",
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("Server-Side Request Forgery")) {
            findings.add(
                IocArtifact(
                    type = "SSRF_TARGET",
                    indicator = "Privileged metadata or loopback service target",
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("Path & Directory Traversal")) {
            findings.add(
                IocArtifact(
                    type = "PATH_TRAVERSAL",
                    indicator = "Directory traversal sequence / sensitive path access",
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("IMSI Catcher")) {
            findings.add(
                IocArtifact(
                    type = "ROGUE_CELLULAR",
                    indicator = "2G downgrade or IMSI catcher identity probe signature",
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("EMF Anomaly")) {
            findings.add(
                IocArtifact(
                    type = "CLOSE_ACCESS_EMF",
                    indicator = String.format(Locale.US, "Magnetic field surge anomaly (EMF=%.2f)", payload.emfSensorReading),
                    confidence = "HIGH"
                )
            )
        } else if (verdict.primaryVector.contains("Evil Twin")) {
            findings.add(
                IocArtifact(
                    type = "EVIL_TWIN_AP",
                    indicator = "802.11 deauthentication flood or rogue beacon detected",
                    confidence = "HIGH"
                )
            )
        }

        findings.add(
            IocArtifact(
                type = "SHA256_CAP64K",
                indicator = SakProvenance.sha256Hex(cappedBytes).take(24),
                confidence = "DIGEST"
            )
        )

        return findings
    }

    private fun isValidIpv4Match(match: MatchResult): Boolean {
        for (groupIdx in 1..4) {
            val octet = match.groupValues[groupIdx].toIntOrNull() ?: return false
            if (octet !in 0..255) return false
        }
        return true
    }
}
