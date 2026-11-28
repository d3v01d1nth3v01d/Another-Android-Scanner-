package com.saki.telemetry.engine

import com.saki.telemetry.core.SakProvenance
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.ln

class SakRustBridge {
    companion object {
        private val DESERIALIZATION_MARKERS = listOf(
            "rO0AB",
            "aced0005",
            "\${jndi:",
            "ObjectInputStream",
            "ysoserial",
            "CommonsCollections"
        )
    }

    suspend fun evaluateFlow(payload: FlowTelemetryPayload): RustAnomalyVerdict =
        withContext(Dispatchers.Default) {
            evaluateFlowSync(payload)
        }

    fun evaluateFlowSync(payload: FlowTelemetryPayload): RustAnomalyVerdict {
        check(SakProvenance.verifyAuthenticity()) {
            "SakProvenance integrity seal verification failed for protocol ${SakProvenance.WRAPPER_PROTOCOL_VERSION}"
        }

        val entropy = computeShannonEntropy(payload.payloadBytes)
        val hikariBlocked = payload.destinationPort in HikariPolicy.RESTRICTED_PORT_SET

        // Tier 1: SHTF Redline check — Hardware EMF NaN / Infinity glitch injection
        val isEmfCorrupted = payload.emfSensorReading.isNaN() ||
            payload.emfSensorReading.isInfinite() ||
            payload.wifiTofMeters.isNaN() ||
            payload.wifiTofMeters.isInfinite()

        if (isEmfCorrupted) {
            val digest = SakProvenance.signEvidencePayload(
                "${payload.flowId}|SHTF|${payload.sourceIp}|${payload.destinationPort}"
            )
            return RustAnomalyVerdict(
                flowId = payload.flowId,
                sourceIp = payload.sourceIp,
                destinationIp = payload.destinationIp,
                destinationPort = payload.destinationPort,
                protocol = payload.protocol,
                severityScore = 9.9f,
                shannonEntropy = entropy,
                threatTier = ThreatTier.SHTF_REDLINED,
                primaryVector = "Hardware EMF NaN/Infinity Glitch",
                explanation = "Non-finite sensor telemetry detected (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters}). Triggering cryptographic lockdown & patch synthesis.",
                hikariPortBlocked = hikariBlocked,
                shtfRedlined = true,
                autoPatchTag = SakProvenance.AUTO_UPGRADE_PATCH_TAG,
                evidenceDigest = digest,
                protocolVersion = SakProvenance.WRAPPER_PROTOCOL_VERSION,
                evaluatedAtEpochMs = payload.timestampEpochMs
            )
        }

        val payloadPreview = String(
            payload.payloadBytes,
            0,
            minOf(payload.payloadBytes.size, 4096),
            Charsets.UTF_8
        )
        val hasDeserializationGadget = DESERIALIZATION_MARKERS.any { marker ->
            payloadPreview.contains(marker, ignoreCase = true)
        }
        val isSynFlood = payload.synPacketsPerSec >= 800
        val isSlowloris = payload.openSockets >= 400 && payload.bytesPerSec < 64
        val isLongRangeWifiTof = payload.wifiTofMeters > 120f

        val isNmapRecon = payload.distinctPortsTouched >= 12
        val isDnsTunneling = payload.destinationPort == 53 && entropy >= 4.2f

        val (severity, tier, vector, explanation) = when {
            hasDeserializationGadget -> Quadruple(
                9.2f,
                ThreatTier.CRITICAL,
                "Deserialization / JNDI Gadget",
                "Deterministic payload matcher flagged gadget signature (entropy %.2f b/B).".format(entropy)
            )
            isSynFlood -> Quadruple(
                8.8f,
                ThreatTier.CRITICAL,
                "TCP SYN Flood Burst",
                "Inbound SYN rate reached ${payload.synPacketsPerSec} pkt/s exceeding deterministic threshold."
            )
            isSlowloris -> Quadruple(
                8.4f,
                ThreatTier.CRITICAL,
                "Slowloris Socket Exhaustion",
                "${payload.openSockets} concurrent half-open sockets at ${payload.bytesPerSec} B/s."
            )
            isLongRangeWifiTof -> Quadruple(
                8.5f,
                ThreatTier.CRITICAL,
                "Long-Range Wi-Fi TOF Anomaly",
                "Measured time-of-flight %.1fm exceeds physical perimeter envelope.".format(payload.wifiTofMeters)
            )
            hikariBlocked && isNmapRecon -> Quadruple(
                7.4f,
                ThreatTier.ELEVATED,
                "Nmap Recon + Hikari Port Touch",
                "Scanned ${payload.distinctPortsTouched} ports and probed restricted Hikari port ${payload.destinationPort}."
            )
            isDnsTunneling -> Quadruple(
                6.8f,
                ThreatTier.ELEVATED,
                "High-Entropy DNS Tunneling",
                "Port 53 payload Shannon entropy %.2f b/B indicates covert exfiltration channel.".format(entropy)
            )
            hikariBlocked -> Quadruple(
                6.5f,
                ThreatTier.ELEVATED,
                "Hikari Restricted Port Touch",
                "Flow attempted connection to policy-blocked port ${payload.destinationPort}/${payload.protocol}."
            )
            isNmapRecon -> Quadruple(
                6.2f,
                ThreatTier.ELEVATED,
                "Nmap Port Sweep Recon",
                "Host touched ${payload.distinctPortsTouched} distinct destination ports in burst window."
            )
            else -> {
                val baseScore = (0.35f + (entropy / 8.0f) * 0.9f).coerceIn(0.2f, 1.85f)
                Quadruple(
                    baseScore,
                    ThreatTier.BASELINE,
                    "Nominal Encrypted Flow",
                    "Standard ${payload.protocol}:${payload.destinationPort} traffic within baseline entropy (%.2f b/B).".format(entropy)
                )
            }
        }

        val digest = SakProvenance.signEvidencePayload(
            "${payload.flowId}|$severity|$entropy|${payload.sourceIp}|${payload.destinationPort}"
        )

        return RustAnomalyVerdict(
            flowId = payload.flowId,
            sourceIp = payload.sourceIp,
            destinationIp = payload.destinationIp,
            destinationPort = payload.destinationPort,
            protocol = payload.protocol,
            severityScore = severity,
            shannonEntropy = entropy,
            threatTier = tier,
            primaryVector = vector,
            explanation = explanation,
            hikariPortBlocked = hikariBlocked,
            shtfRedlined = false,
            autoPatchTag = null,
            evidenceDigest = digest,
            protocolVersion = SakProvenance.WRAPPER_PROTOCOL_VERSION,
            evaluatedAtEpochMs = payload.timestampEpochMs
        )
    }

    fun computeShannonEntropy(bytes: ByteArray): Float {
        if (bytes.isEmpty()) return 0f
        val counts = IntArray(256)
        for (b in bytes) {
            counts[b.toInt() and 0xFF]++
        }
        val len = bytes.size.toDouble()
        var entropy = 0.0
        val ln2 = ln(2.0)
        for (count in counts) {
            if (count > 0) {
                val p = count / len
                entropy -= p * (ln(p) / ln2)
            }
        }
        return entropy.toFloat().coerceIn(0f, 8f)
    }

    private data class Quadruple<A, B, C, D>(
        val first: A,
        val second: B,
        val third: C,
        val fourth: D
    )
}
