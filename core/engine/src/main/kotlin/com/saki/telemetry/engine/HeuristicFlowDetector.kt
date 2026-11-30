package com.saki.telemetry.engine

import com.saki.telemetry.core.SakProvenance
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale
import kotlin.math.ln

/**
 * Deterministic Kotlin heuristic flow detector for simulated telemetry demonstrations.
 *
 * Returns unsigned [FlowAnomalyVerdict] instances. Cryptographic signing is intentionally
 * performed downstream by [CoreKernelOrchestrator] after IOC extraction and storage bounding
 * so every evidence field is covered by the final HMAC signature.
 */
class HeuristicFlowDetector : FlowDetector {
    companion object {
        const val MAX_FLOW_ID_LENGTH: Int = 128
        const val MAX_IP_LENGTH: Int = 64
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
        private val HEX_HEXTET_PATTERN = Regex("^[0-9a-fA-F]{1,4}$")

        // Raw Java Object Serialization Stream header (STREAM_MAGIC 0xACED, STREAM_VERSION 0x0005)
        private val JAVA_SERIALIZATION_MAGIC = byteArrayOf(
            0xAC.toByte(),
            0xED.toByte(),
            0x00,
            0x05
        )

        private val DESERIALIZATION_TEXT_MARKERS = listOf(
            "rO0AB",
            "aced0005",
            "\${jndi:",
            "ObjectInputStream",
            "ysoserial",
            "CommonsCollections"
        )

        private val RCE_MARKERS = listOf(
            "; cat /etc/passwd", "| /bin/sh", "| /bin/bash", "$(whoami)", "`id`",
            "cmd.exe /c", "/bin/busybox", "curl -s | bash", "wget -qO- | sh"
        )
        private val SQLI_MARKERS = listOf(
            "' or '1'='1", "union select", "sleep(", "benchmark(", "-- -",
            "information_schema", "'; drop table", "' or 1=1"
        )
        private val SSRF_MARKERS = listOf(
            "169.254.169.254", "metadata.google.internal", "127.0.0.1/admin",
            "http://localhost:", "http://169.254."
        )
        private val PATH_TRAVERSAL_MARKERS = listOf(
            "../../", "..\\..\\", "..%2f..%2f", "/etc/passwd", "/etc/shadow", "windows/system32/cmd.exe"
        )
        private val XSS_MARKERS = listOf(
            "<script>", "javascript:", "onerror=", "onload=", "<svg/onload=", "<iframe"
        )
        private val BANNER_GRAB_MARKERS = listOf(
            "ssh-2.0-", "head / http/1.", "nikto", "masscan", "zgrab", "banner_grab"
        )
        private val OSINT_SCANNER_MARKERS = listOf(
            "shodan", "censys", "project sonar", "nuclei", "securitytrails"
        )
        private val EVIL_TWIN_MARKERS = listOf(
            "evil_twin_beacon", "deauth_flood", "karma_attack", "rogue_ap"
        )
        private val IMSI_CATCHER_MARKERS = listOf(
            "imsi_catcher", "2g_downgrade", "silent_sms_ping", "cell_id_anomaly", "stingray_probe"
        )
        private val WIRELESS_INJECTION_MARKERS = listOf(
            "radiotap", "airplay_inject", "packet_injection_probe", "monitor_mode_probe"
        )
        private val BLE_SNIFFING_MARKERS = listOf(
            "att_read_req", "gatt_explorer", "ble_sniffer", "ble_att_probe"
        )
        private val RFID_NFC_RELAY_MARKERS = listOf(
            "rfid_clone", "mifare_classic_crack", "nfc_relay", "apdu_sniff", "uid_emulation"
        )
        private val PROBE_TRACKING_MARKERS = listOf(
            "wifi_probe_track", "mac_sweep", "80211_probe_request", "bssid_probe"
        )
        private val PHISHING_MARKERS = listOf(
            "login.php", "verify-account", "signin-auth", "xn--", "credential-harvest"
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

        if (payload.destinationPort !in 0..65_535) {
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
            warnings.add("Payload truncated to ${MAX_ENTROPY_INSPECTION_BYTES}B for inspection")
        }

        val entropy = computeShannonEntropy(payload.payloadBytes, inspectedLen)
        val hikariRestrictedPortMatch = destinationPort in HikariPolicy.RESTRICTED_PORT_SET

        val isSensorInputMalformed = !payload.emfSensorReading.isFinite() ||
            !payload.wifiTofMeters.isFinite() ||
            payload.wifiTofMeters < 0f

        val hasBinaryJavaMagic = containsByteSequence(
            haystack = payload.payloadBytes,
            length = inspectedLen,
            needle = JAVA_SERIALIZATION_MAGIC
        )
        val payloadPreview = if (inspectedLen > 0) {
            String(payload.payloadBytes, 0, inspectedLen, Charsets.UTF_8)
        } else {
            ""
        }
        val hasDeserializationGadget = hasBinaryJavaMagic || DESERIALIZATION_TEXT_MARKERS.any { marker ->
            payloadPreview.contains(marker, ignoreCase = true)
        }
        val hasRce = RCE_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasSqli = SQLI_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasSsrf = SSRF_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasPathTraversal = PATH_TRAVERSAL_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasXss = XSS_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasBannerGrab = BANNER_GRAB_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasOsintScanner = OSINT_SCANNER_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasEvilTwin = EVIL_TWIN_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasImsiCatcher = IMSI_CATCHER_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasWirelessInjection = WIRELESS_INJECTION_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasBleSniffing = BLE_SNIFFING_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) } || normalizedProto == "BLE"
        val hasRfidNfcRelay = RFID_NFC_RELAY_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasProbeTracking = PROBE_TRACKING_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }
        val hasPhishing = PHISHING_MARKERS.any { payloadPreview.contains(it, ignoreCase = true) }

        val isSynFlood = synRate >= SYN_FLOOD_THRESHOLD_PPS
        val isSlowloris = openSockets >= SLOWLORIS_MIN_SOCKETS && bytesPerSec < SLOWLORIS_MAX_BPS
        val isLongRangeWifiTof = !isSensorInputMalformed && payload.wifiTofMeters > LONG_RANGE_TOF_METERS
        val isProximityEmfSpike = !isSensorInputMalformed && payload.emfSensorReading > 5.0f
        val isNetworkSpike = bytesPerSec >= 5_000_000
        val isAmplification = (destinationPort in setOf(123, 1900, 161, 389, 11211) && protocol == "UDP" && bytesPerSec >= 200_000)
        val isNmapRecon = distinctPorts >= NMAP_RECON_DISTINCT_PORTS
        val isDnsTunneling = destinationPort == 53 &&
            inspectedLen >= DNS_TUNNEL_MIN_BYTES &&
            entropy >= DNS_TUNNEL_MIN_ENTROPY

        val networkClassification = when {
            hasRce -> RuleClassification(
                severity = 9.4f,
                tier = ThreatTier.CRITICAL,
                vector = "Command Injection / RCE Marker",
                explanation = "Inspected payload contained high-confidence shell metacharacters or command execution markers."
            )
            hasDeserializationGadget -> RuleClassification(
                severity = 9.2f,
                tier = ThreatTier.CRITICAL,
                vector = "Deserialization / JNDI Marker",
                explanation = String.format(
                    Locale.US,
                    "Kotlin heuristic matcher flagged Java binary magic or gadget token in inspected payload (entropy %.2f b/B).",
                    entropy
                )
            )
            hasSqli -> RuleClassification(
                severity = 9.1f,
                tier = ThreatTier.CRITICAL,
                vector = "SQL Injection Heuristic (SQLi)",
                explanation = "Inspected payload matched canonical SQL injection tautology or database enumeration syntax."
            )
            hasSsrf -> RuleClassification(
                severity = 9.0f,
                tier = ThreatTier.CRITICAL,
                vector = "Server-Side Request Forgery (SSRF)",
                explanation = "Flow targeted cloud metadata endpoint (169.254.169.254) or privileged loopback service."
            )
            hasImsiCatcher -> RuleClassification(
                severity = 8.9f,
                tier = ThreatTier.CRITICAL,
                vector = "Rogue Cellular Base Station / IMSI Catcher",
                explanation = "Heuristic match for 2G downgrade anomaly or active IMSI catcher identity probe."
            )
            isProximityEmfSpike -> RuleClassification(
                severity = 8.9f,
                tier = ThreatTier.CRITICAL,
                vector = "Close-Access EMF Anomaly / Hardware Implant",
                explanation = String.format(
                    Locale.US,
                    "Hardware magnetometer normalized EMF %.2f exceeded 5.0 threshold, indicating proximity implant or near-field tap.",
                    payload.emfSensorReading
                )
            )
            isSynFlood -> RuleClassification(
                severity = 8.8f,
                tier = ThreatTier.CRITICAL,
                vector = "TCP SYN Burst Heuristic",
                explanation = "Simulated SYN rate reached $synRate pkt/s (threshold >= $SYN_FLOOD_THRESHOLD_PPS pkt/s)."
            )
            hasPathTraversal -> RuleClassification(
                severity = 8.7f,
                tier = ThreatTier.CRITICAL,
                vector = "Path & Directory Traversal",
                explanation = "Inspected payload contained directory escape sequence or sensitive filesystem target (/etc/passwd)."
            )
            hasEvilTwin -> RuleClassification(
                severity = 8.6f,
                tier = ThreatTier.CRITICAL,
                vector = "Evil Twin / Rogue AP Interception",
                explanation = "802.11 beacon anomaly or deauthentication flood indicator identified in wireless stream."
            )
            isAmplification -> RuleClassification(
                severity = 8.6f,
                tier = ThreatTier.CRITICAL,
                vector = "Amplification & Reflection Attack",
                explanation = "High-throughput reflection flow on UDP port $destinationPort at $bytesPerSec B/s."
            )
            isNetworkSpike -> RuleClassification(
                severity = 8.5f,
                tier = ThreatTier.CRITICAL,
                vector = "Network Spike / Traffic Surge Anomaly",
                explanation = "Sudden traffic surge reached $bytesPerSec B/s (threshold >= 5 MB/s)."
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
            isSlowloris -> RuleClassification(
                severity = 8.4f,
                tier = ThreatTier.CRITICAL,
                vector = "Slowloris Socket Heuristic",
                explanation = "$openSockets concurrent half-open sockets at $bytesPerSec B/s."
            )
            hasWirelessInjection -> RuleClassification(
                severity = 8.3f,
                tier = ThreatTier.ELEVATED,
                vector = "Wireless Packet Injection / Monitor Mode Probing",
                explanation = "Frame contained radiotap metadata or raw 802.11 monitor injection indicators."
            )
            hasRfidNfcRelay -> RuleClassification(
                severity = 8.2f,
                tier = ThreatTier.ELEVATED,
                vector = "RFID Cloning / NFC Relay Eavesdropping",
                explanation = "Proximity telemetry identified APDU relay markers or unauthorized NFC eavesdropping."
            )
            hasXss -> RuleClassification(
                severity = 8.2f,
                tier = ThreatTier.ELEVATED,
                vector = "Cross-Site Scripting (XSS)",
                explanation = "Inspected payload contained unencoded JavaScript execution or event handler markers."
            )
            hasBleSniffing -> RuleClassification(
                severity = 8.1f,
                tier = ThreatTier.ELEVATED,
                vector = "BLE ATT Protocol Sniffing",
                explanation = "Bluetooth Low Energy ATT/GATT enumeration or attribute sniffing markers observed."
            )
            hasPhishing -> RuleClassification(
                severity = 7.6f,
                tier = ThreatTier.ELEVATED,
                vector = "Phishing / Credential Harvester",
                explanation = "Flow contained known credential harvesting URI patterns or typo-squatting indicators."
            )
            hikariRestrictedPortMatch && isNmapRecon -> RuleClassification(
                severity = 7.4f,
                tier = ThreatTier.ELEVATED,
                vector = "Port Sweep + Restricted Port Policy Match",
                explanation = "Flow touched $distinctPorts ports and targeted policy-restricted port $destinationPort (no firewall enforcement verified)."
            )
            hasProbeTracking -> RuleClassification(
                severity = 7.3f,
                tier = ThreatTier.ELEVATED,
                vector = "802.11 Probe Request Tracking",
                explanation = "Client Wi-Fi probe request tracking or MAC sweep pattern detected."
            )
            hasBannerGrab -> RuleClassification(
                severity = 7.2f,
                tier = ThreatTier.ELEVATED,
                vector = "Banner Grabbing & Service Fingerprinting",
                explanation = "Flow contained automated service discovery or banner query signatures."
            )
            hasOsintScanner -> RuleClassification(
                severity = 6.9f,
                tier = ThreatTier.ELEVATED,
                vector = "OSINT & Asset Discovery Scanner Probe",
                explanation = "External threat intelligence or scanner footprint identified (Shodan/Censys/Nuclei)."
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
            hikariRestrictedPortMatch -> RuleClassification(
                severity = 6.5f,
                tier = ThreatTier.ELEVATED,
                vector = "Restricted Port Policy Match",
                explanation = "Flow targeted policy-restricted port $destinationPort/$protocol (policy match only; not enforcement-verified)."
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

        val finalClassification = if (isSensorInputMalformed) {
            warnings.add(
                "Malformed simulated sensor input (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters})"
            )
            if (networkClassification.tier != ThreatTier.BASELINE) {
                RuleClassification(
                    severity = maxOf(9.9f, networkClassification.severity),
                    tier = ThreatTier.SENSOR_FAULT,
                    vector = "Simulated Sensor Input Fault + ${networkClassification.vector}",
                    explanation = "Malformed simulated sensor telemetry (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters}) alongside network indicator: ${networkClassification.explanation}"
                )
            } else {
                RuleClassification(
                    severity = 9.9f,
                    tier = ThreatTier.SENSOR_FAULT,
                    vector = "Simulated Sensor Input Fault (NaN/Inf/Invalid)",
                    explanation = "Untrusted simulated sensor telemetry contained non-finite or out-of-bounds values (EMF=${payload.emfSensorReading}, TOF=${payload.wifiTofMeters}). Classified as simulated fault condition."
                )
            }
        } else {
            networkClassification
        }

        return FlowAnomalyVerdict(
            flowId = flowId,
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            destinationPort = destinationPort,
            protocol = protocol,
            severityScore = finalClassification.severity,
            shannonEntropy = entropy,
            threatTier = finalClassification.tier,
            primaryVector = finalClassification.vector,
            explanation = finalClassification.explanation,
            hikariRestrictedPortMatch = hikariRestrictedPortMatch,
            sensorFaultDetected = isSensorInputMalformed,
            isSimulated = payload.isSimulated,
            validationWarnings = warnings,
            evidenceSignature = "",
            signingKeyAlias = "",
            detectorEngineId = engineId,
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

    private fun containsByteSequence(haystack: ByteArray, length: Int, needle: ByteArray): Boolean {
        val effectiveLen = minOf(length, haystack.size)
        if (needle.isEmpty() || effectiveLen < needle.size) return false
        val limit = effectiveLen - needle.size
        outer@ for (i in 0..limit) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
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
        if (isValidIpv4(cleaned) || isValidIpv6(cleaned)) {
            return cleaned
        }
        warnings.add("Unverified $fieldName format '$cleaned'")
        return cleaned
    }

    private fun isValidIpv4(ip: String): Boolean {
        val match = IPV4_PATTERN.matchEntire(ip) ?: return false
        return (1..4).all { idx ->
            val octet = match.groupValues[idx].toIntOrNull()
            octet != null && octet in 0..255
        }
    }

    private fun isValidIpv6(ip: String): Boolean {
        if (ip.length !in 2..45 || !ip.contains(':')) return false
        val halves = ip.split("::")
        if (halves.size > 2) return false
        val compressed = halves.size == 2

        val leftTokens = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
        val rightTokens = if (!compressed || halves[1].isEmpty()) emptyList() else halves[1].split(':')

        if (!compressed && leftTokens.isEmpty()) return false

        var hextets = 0
        for (token in leftTokens) {
            if (token.contains('.') && !compressed && token === leftTokens.last()) {
                if (!isValidIpv4(token)) return false
                hextets += 2
            } else if (HEX_HEXTET_PATTERN.matches(token)) {
                hextets += 1
            } else {
                return false
            }
        }
        for (i in rightTokens.indices) {
            val token = rightTokens[i]
            if (token.contains('.') && i == rightTokens.lastIndex) {
                if (!isValidIpv4(token)) return false
                hextets += 2
            } else if (HEX_HEXTET_PATTERN.matches(token)) {
                hextets += 1
            } else {
                return false
            }
        }
        return if (compressed) hextets < 8 else hextets == 8
    }

    private data class RuleClassification(
        val severity: Float,
        val tier: ThreatTier,
        val vector: String,
        val explanation: String
    )
}
