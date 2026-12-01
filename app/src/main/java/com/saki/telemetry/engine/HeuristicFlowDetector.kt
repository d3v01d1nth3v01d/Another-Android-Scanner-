package com.saki.telemetry.engine

import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale
import kotlin.math.ln

/**
 * Deterministic Kotlin heuristic flow detector for simulated telemetry demonstrations.
 *
 * Replaces the former misnamed `SakRustBridge` class. All input fields (including simulated
 * sensor readings, ports, counters, IP strings, and payload buffers) are treated as untrusted,
 * validated, and bounded before rule evaluation. Every verdict is authenticated with a keyed
 * HMAC-SHA256 signature from [SakCryptoVault].
 */
class HeuristicFlowDetector(
    private val cryptoVault: SakCryptoVault
) : FlowDetector {
    companion object {
        const val MAX_FLOW_ID_LENGTH: Int = 128
        const val MAX_IP_LENGTH: Int = 64
        const val MAX_MARKER_PREVIEW_BYTES: Int = 4_096
        const val MAX_ENTROPY_INSPECTION_BYTES: Int = 65_536

        const val SYN_FLOOD_THRESHOLD_PPS: Int = 800
        const val SLOWLORIS_MIN_SOCKETS: Int = 400
        const val SLOWLORIS_MAX_BPS: Int = 64
        const val LONG_RANGE_TOF_METERS: Float = 120f
        const val NMAP_RECON_DISTINCT_PORTS: Int = 12
        const val DNS_TUNNEL_MIN_BYTES: Int = 32
        const val DNS_TUNNEL_MIN_ENTROPY: Float = 4.2f

        private val ALLOWED_PROTOCOLS = setOf("TCP", "UDP", "ICMP", "OTHER")
        private val IPV4_PATTERN = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")
        private val IPV6_PATTERN = Regex("^[0-9a-fA-F:]{2,45}$")

        private val DESERIALIZATION_MARKERS = listOf(
            "rO0AB",
            "aced0005",
            "\${jndi:",
            "ObjectInputStream",
            "ysoserial",
            "CommonsCollections"
        )
    }

    override val engineId: String = SakProvenance.DETECTOR_ENGINE_ID

    override suspend fun evaluateFlow(payload: FlowTelemetryPayload): FlowAnomalyVerdict =
        withContext(Dispatchers.Default) {
            evaluateFlowSync(payload)
        }

    override fun evaluateFlowSync(payload: FlowTelemetryPayload): FlowAnomalyVerdict {
        val warnings = mutableListOf<String>()

        val flowId = payload.flowId.trim().take(MAX_FLOW_ID_LENGTH).ifEmpty {
            warnings.add("Blank flowId normalized")
            "UNSPECIFIED-FLOW"
        }

        val sourceIp = normalizeEndpointIp(payload.sourceIp, "sourceIp", warnings)
        val destinationIp = normalizeEndpointIp(payload.destinationIp, "destinationIp", warnings)

        val portInRange = payload.destinationPort in 0..65_535
        if (!portInRange) {
            warnings.add("Out-of-range destinationPort=${payload.destinationPort} clamped")
        }
        val destinationPort = payload.destinationPort.coerceIn(0, 65_535)

        val normalizedProto = payload.protocol.trim().uppercase(Locale.US)
        val protocol = if (normalizedProto in ALLOWED_PROTOCOLS) {
            normalizedProto
        } else {
            warnings.add("Unsupported protocol '${payload.protocol.take(16)}' mapped to OTHER")
            "OTHER"
        }

        val synRate = if (payload.synPacketsPerSec < 0) {
            warnings.add("Negative synPacketsPerSec=${payload.synPacketsPerSec} clamped to 0")
            0
        } else {
            payload.synPacketsPerSec
        }

        val distinctPorts = if (payload.distinctPortsTouched < 0) {
            warnings.add("Negative distinctPortsTouched=${payload.distinctPortsTouched} clamped to 0")
            0
        } else {
            payload.distinctPortsTouched
        }

        val openSockets = if (payload.openSockets < 0) {
            warnings.add("Negative openSockets=${payload.openSockets} clamped to 0")
            0
        } else {
            payload.openSockets
        }

        val bytesPerSec = if (payload.bytesPerSec < 0) {
            warnings.add("Negative bytesPerSec=${payload.bytesPerSec} clamped to 0")
            0
        } else {
            payload.bytesPerSec
        }

        val inspectedLen = minOf(payload.payloadBytes.size, MAX_ENTROPY_INSPECTION_BYTES)
        if (payload.payloadBytes.size > MAX_ENTROPY_INSPECTION_BYTES) {
            warnings.add("Payload truncated to ${MAX_ENTROPY_INSPECTION_BYTES}B for entropy analysis")
        }

        val entropy = computeShannonEntropy(payload.payloadBytes, inspectedLen)
        val hikariBlocked = destinationPort in HikariPolicy.RESTRICTED_PORT_SET

        // Treat sensor readings strictly as untrusted input: non-finite or negative TOF is a
        // simulated sensor input fault rather than proof of physical tampering.
        val isSensorInputMalformed = !payload.emfSensorReading.isFinite() ||
            !payload.wifiTofMeters.isFinite() ||
            payload.wifiTofMeters < 0f

        if (isSensorInputMalformed) {
            warnings.add(
                "Malformed simulated sensor input (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters})"
            )
            return buildSignedVerdict(
                flowId = flowId,
                sourceIp = sourceIp,
                destinationIp = destinationIp,
                destinationPort = destinationPort,
                protocol = protocol,
                severityScore = 9.9f,
                shannonEntropy = entropy,
                threatTier = ThreatTier.SENSOR_FAULT,
                primaryVector = "Simulated Sensor Input Fault (NaN/Inf/Invalid)",
                explanation = "Untrusted simulated sensor telemetry contained non-finite or out-of-bounds values (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters}). Classified as simulated fault condition.",
                hikariPortBlocked = hikariBlocked,
                sensorFaultDetected = true,
                isSimulated = payload.isSimulated,
                validationWarnings = warnings,
                evaluatedAtEpochMs = payload.timestampEpochMs
            )
        }

        val previewLen = minOf(payload.payloadBytes.size, MAX_MARKER_PREVIEW_BYTES)
        val payloadPreview = if (previewLen > 0) {
            String(payload.payloadBytes, 0, previewLen, Charsets.UTF_8)
        } else {
            ""
        }

        val hasDeserializationGadget = DESERIALIZATION_MARKERS.any { marker ->
            payloadPreview.contains(marker, ignoreCase = true)
        }
        val isSynFlood = synRate >= SYN_FLOOD_THRESHOLD_PPS
        val isSlowloris = openSockets >= SLOWLORIS_MIN_SOCKETS && bytesPerSec < SLOWLORIS_MAX_BPS
        val isLongRangeWifiTof = payload.wifiTofMeters > LONG_RANGE_TOF_METERS
        val isNmapRecon = distinctPorts >= NMAP_RECON_DISTINCT_PORTS
        val isDnsTunneling = destinationPort == 53 &&
            inspectedLen >= DNS_TUNNEL_MIN_BYTES &&
            entropy >= DNS_TUNNEL_MIN_ENTROPY

        val classification = when {
            hasDeserializationGadget -> RuleClassification(
                severity = 9.2f,
                tier = ThreatTier.CRITICAL,
                vector = "Deserialization / JNDI Marker",
                explanation = String.format(
                    Locale.US,
                    "Kotlin heuristic matcher flagged known gadget token in payload prefix (entropy %.2f b/B).",
                    entropy
                )
            )

            isSynFlood -> RuleClassification(
                severity = 8.8f,
                tier = ThreatTier.CRITICAL,
                vector = "TCP SYN Burst Heuristic",
                explanation = "Simulated SYN rate reached $synRate pkt/s (threshold >= $SYN_FLOOD_THRESHOLD_PPS pkt/s)."
            )

            isSlowloris -> RuleClassification(
                severity = 8.4f,
                tier = ThreatTier.CRITICAL,
                vector = "Slowloris Socket Heuristic",
                explanation = "$openSockets concurrent half-open sockets at $bytesPerSec B/s."
            )

            isLongRangeWifiTof -> RuleClassification(
                severity = 8.5f,
                tier = ThreatTier.CRITICAL,
                vector = "Simulated Wi-Fi TOF Threshold",
                explanation = String.format(
                    Locale.US,
                    "Simulated time-of-flight %.1fm exceeded %.1fm heuristic threshold.",
                    payload.wifiTofMeters,
                    LONG_RANGE_TOF_METERS
                )
            )

            hikariBlocked && isNmapRecon -> RuleClassification(
                severity = 7.4f,
                tier = ThreatTier.ELEVATED,
                vector = "Port Sweep + Restricted Port Policy",
                explanation = "Flow touched $distinctPorts ports and targeted policy-restricted port $destinationPort."
            )

            isDnsTunneling -> RuleClassification(
                severity = 6.8f,
                tier = ThreatTier.ELEVATED,
                vector = "High-Entropy Port 53 Heuristic",
                explanation = String.format(
                    Locale.US,
                    "Port 53 payload (${inspectedLen}B) Shannon entropy %.2f b/B exceeded %.1f b/B threshold.",
                    entropy,
                    DNS_TUNNEL_MIN_ENTROPY
                )
            )

            hikariBlocked -> RuleClassification(
                severity = 6.5f,
                tier = ThreatTier.ELEVATED,
                vector = "Restricted Port Policy Match",
                explanation = "Flow targeted policy-restricted port $destinationPort/$protocol."
            )

            isNmapRecon -> RuleClassification(
                severity = 6.2f,
                tier = ThreatTier.ELEVATED,
                vector = "Multi-Port Sweep Heuristic",
                explanation = "Flow touched $distinctPorts distinct destination ports (threshold >= $NMAP_RECON_DISTINCT_PORTS)."
            )

            else -> {
                val baseScore = (0.35f + (entropy / 8.0f) * 0.9f).coerceIn(0.2f, 1.85f)
                RuleClassification(
                    severity = baseScore,
                    tier = ThreatTier.BASELINE,
                    vector = "Nominal Baseline Flow",
                    explanation = String.format(
                        Locale.US,
                        "Simulated %s:%d traffic within heuristic baseline (entropy %.2f b/B).",
                        protocol,
                        destinationPort,
                        entropy
                    )
                )
            }
        }

        return buildSignedVerdict(
            flowId = flowId,
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            destinationPort = destinationPort,
            protocol = protocol,
            severityScore = classification.severity,
            shannonEntropy = entropy,
            threatTier = classification.tier,
            primaryVector = classification.vector,
            explanation = classification.explanation,
            hikariPortBlocked = hikariBlocked,
            sensorFaultDetected = false,
            isSimulated = payload.isSimulated,
            validationWarnings = warnings,
            evaluatedAtEpochMs = payload.timestampEpochMs
        )
    }

    override fun computeShannonEntropy(bytes: ByteArray): Float =
        computeShannonEntropy(bytes, minOf(bytes.size, MAX_ENTROPY_INSPECTION_BYTES))

    private fun computeShannonEntropy(bytes: ByteArray, length: Int): Float {
        if (length <= 0 || bytes.isEmpty()) return 0f
        val effectiveLen = minOf(length, bytes.size)
        val counts = IntArray(256)
        for (i in 0 until effectiveLen) {
            counts[bytes[i].toInt() and 0xFF]++
        }
        val len = effectiveLen.toDouble()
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

    private fun buildSignedVerdict(
        flowId: String,
        sourceIp: String,
        destinationIp: String,
        destinationPort: Int,
        protocol: String,
        severityScore: Float,
        shannonEntropy: Float,
        threatTier: ThreatTier,
        primaryVector: String,
        explanation: String,
        hikariPortBlocked: Boolean,
        sensorFaultDetected: Boolean,
        isSimulated: Boolean,
        validationWarnings: List<String>,
        evaluatedAtEpochMs: Long
    ): FlowAnomalyVerdict {
        val unsigned = FlowAnomalyVerdict(
            flowId = flowId,
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            destinationPort = destinationPort,
            protocol = protocol,
            severityScore = severityScore,
            shannonEntropy = shannonEntropy,
            threatTier = threatTier,
            primaryVector = primaryVector,
            explanation = explanation,
            hikariPortBlocked = hikariPortBlocked,
            sensorFaultDetected = sensorFaultDetected,
            isSimulated = isSimulated,
            validationWarnings = validationWarnings,
            evidenceSignature = "",
            signingKeyAlias = "",
            detectorEngineId = engineId,
            evaluatedAtEpochMs = evaluatedAtEpochMs
        )
        val signed = cryptoVault.signEvidence(unsigned.canonicalSigningMaterial())
        return unsigned.copy(
            evidenceSignature = signed.signatureHex,
            signingKeyAlias = signed.keyAlias
        )
    }

    private fun normalizeEndpointIp(
        rawIp: String,
        fieldName: String,
        warnings: MutableList<String>
    ): String {
        val cleaned = rawIp.trim().take(MAX_IP_LENGTH)
        if (cleaned.isEmpty()) {
            warnings.add("Blank $fieldName normalized to 0.0.0.0")
            return "0.0.0.0"
        }
        val ipv4Match = IPV4_PATTERN.matchEntire(cleaned)
        if (ipv4Match != null) {
            val allValid = (1..4).all { idx ->
                val octet = ipv4Match.groupValues[idx].toIntOrNull()
                octet != null && octet in 0..255
            }
            if (allValid) return cleaned
        }
        if (cleaned.contains(':') && IPV6_PATTERN.matches(cleaned)) {
            return cleaned
        }
        warnings.add("Unverified $fieldName format '$cleaned'")
        return cleaned
    }

    private data class RuleClassification(
        val severity: Float,
        val tier: ThreatTier,
        val vector: String,
        val explanation: String
    )
}
