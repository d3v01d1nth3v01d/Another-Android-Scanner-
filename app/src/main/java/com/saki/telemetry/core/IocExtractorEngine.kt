package com.saki.telemetry.core

import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.engine.RustAnomalyVerdict

class IocExtractorEngine {
    companion object {
        const val MAX_IOC_PAYLOAD_BYTES: Int = 65_536 // 64 KB cap per roadmap
        const val IOC_TRIGGER_SEVERITY: Float = 7.0f

        private val GADGET_REGEX = Regex(
            "(?i)(\\$\\{jndi:[^\\s}]+\\}|rO0AB[A-Za-z0-9+/=]{4,}|aced0005|ObjectInputStream|Runtime\\.getRuntime)"
        )
        private val IP_REGEX = Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b")
    }

    fun extractIfEligible(
        payload: FlowTelemetryPayload,
        verdict: RustAnomalyVerdict
    ): List<IocArtifact> {
        if (verdict.severityScore < IOC_TRIGGER_SEVERITY && !verdict.shtfRedlined) {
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
                indicator = "${payload.sourceIp} -> ${payload.destinationIp}:${payload.destinationPort}/${payload.protocol}",
                confidence = if (verdict.severityScore >= 8.5f) "HIGH" else "MEDIUM"
            )
        )

        if (verdict.hikariPortBlocked) {
            findings.add(
                IocArtifact(
                    type = "HIKARI_PORT",
                    indicator = "Restricted port ${payload.destinationPort} (${payload.protocol}) blocked",
                    confidence = "HIGH"
                )
            )
        }

        GADGET_REGEX.findAll(cappedText).take(3).forEach { match ->
            findings.add(
                IocArtifact(
                    type = "DESER_GADGET",
                    indicator = match.value.take(64),
                    confidence = "CRITICAL"
                )
            )
        }

        IP_REGEX.findAll(cappedText)
            .map { it.value }
            .distinct()
            .filter { it != payload.sourceIp && it != payload.destinationIp }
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

        if (verdict.shtfRedlined) {
            findings.add(
                IocArtifact(
                    type = "HARDWARE_EMF",
                    indicator = "Non-finite sensor vector (NaN/Inf) • patch=${SakProvenance.AUTO_UPGRADE_PATCH_TAG}",
                    confidence = "CRITICAL"
                )
            )
        } else if (payload.synPacketsPerSec >= 800) {
            findings.add(
                IocArtifact(
                    type = "SYN_FLOOD",
                    indicator = "${payload.synPacketsPerSec} SYN/s burst",
                    confidence = "HIGH"
                )
            )
        } else if (payload.wifiTofMeters > 120f) {
            findings.add(
                IocArtifact(
                    type = "WIFI_TOF",
                    indicator = "Long-range TOF anomaly %.1fm".format(payload.wifiTofMeters),
                    confidence = "HIGH"
                )
            )
        }

        findings.add(
            IocArtifact(
                type = "SHA256_CAP64K",
                indicator = SakProvenance.sha256Hex(cappedBytes).take(24),
                confidence = "VERIFIED"
            )
        )

        return findings
    }
}
