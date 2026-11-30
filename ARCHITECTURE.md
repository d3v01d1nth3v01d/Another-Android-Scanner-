# SAKI Telemetry — System Architecture & Technical Specification

**Repository:** `d3v01d1nth3v01d/Another-Android-Scanner-`  
**Application ID:** `com.saki.telemetry`  
**Toolchain:** Gradle 9.9.3 / AGP 9.5.3 / Kotlin 2.4.21 / Room 2.8.5 / Compose BOM 2026.11.01  
**Target / Compile SDK:** `targetSdk 36` / `compileSdk 37.1` / `minSdk 26`  

---

## 1. High-Level Modular Topology

The application enforces strict acyclic dependency inversion centered around the pure-JVM `:core:model` domain layer:

```
                            ┌────────────────────────┐
                            │         :app           │
                            │  (Compose, Stage 1/2)  │
                            └───────────┬────────────┘
                                        │
           ┌────────────────────────────┼────────────────────────────┐
           ▼                            ▼                            ▼
  ┌──────────────────┐        ┌──────────────────┐        ┌──────────────────┐
  │   :core:work     │        │   :core:data     │        │  :core:security  │
  │ (Batch / Workers)│        │ (Room, DataStore)│        │ (Keystore Crypto)│
  └────────┬─────────┘        └─────────┬────────┘        └─────────┬────────┘
           │                            │                           │
           └────────────────────────────┼───────────────────────────┘
                                        ▼
                              ┌──────────────────┐
                              │  :core:engine    │
                              │(Heuristics / IOC)│
                              └─────────┬────────┘
                                        ▼
                              ┌──────────────────┐
                              │   :core:model    │
                              │(Pure-JVM Domain) │
                              └──────────────────┘
```

Supporting subprojects:
- `:lint-checks`: Custom Android Lint rules enforcing zero raw logs (`LogNotTimber`), banned weak crypto algorithms, unparameterized raw SQL, and hardcoded secrets.
- `:baselineprofile`: Macrobenchmark Baseline Profile generation for R8 Full Mode startup optimization.
- `build-logic`: Composite build convention plugins (`saki.android.application`, `saki.android.compose`, `saki.android.room`, `saki.android.library`, `saki.jvm.library`).

---

## 2. Tiered 3-Stage Telemetry Operational Model

Saki Telemetry follows a least-privilege, zero-trust progressive operational model:

| Stage | Mode | Required Permissions | Mechanism | Primary Artifacts |
|---|---|---|---|---|
| **Stage 0** | Isolated Simulation | **0 Permissions** | Deterministic synthetic flow generator & heuristic matcher. | Bounded signed verdicts (`saki_telemetry_vault.db`) |
| **Stage 1** | Local Network & Sensory | `BIND_VPN_SERVICE`, `POST_NOTIFICATIONS` | Local TUN loop (`VpnService`), hardware magnetometer EMF sensing (`Sensor.TYPE_MAGNETIC_FIELD`, `<=200Hz`, 0 permissions), gated Wi-Fi RTT. | SHA-256 verified PCAP slices (`filesDir/captures/`), live stream |
| **Stage 2** | Privileged Diagnostic Bridge | Shizuku permission (`uid=2000`) | Out-of-process AIDL `ISakiShizukuCollector` running in `app_process` for read-only socket table audits (`/proc/net/{tcp,udp}`). | Aggregated socket states, flow correlation |

### Stage 1: Flight Recorder PCAP Ring Buffer (`RingBufferPcapWriter`)
- Captures raw IP frames using standard `LINKTYPE_RAW` (`DLT_RAW = 101`).
- Bounded in-memory FIFO ring buffer (256 packets / 1 MB default limit) preventing memory pressure.
- Little-endian PCAP v2.4 header with microsecond timestamps.
- Generates a SHA-256 tamper-evident integrity digest computed via streaming `DigestOutputStream`.
- Automated flush on Critical/Elevated alert escalation to private app storage (`filesDir/captures/saki_alert_<timestamp>.pcap`).

### Stage 2: Isolated Shizuku AIDL Service (`SakiShizukuUserService`)
- Binder interface `ISakiShizukuCollector.aidl` with strict bitmask selector (no shell execution, no arbitrary file path strings).
- Reads tagged snapshot lines from `/proc/net/tcp` and `/proc/net/udp` under shell UID 2000.
- Decodes hex socket endpoints, inodes, and socket states into structured `ProcNetSocketRow` objects.
- Lifecycle-safe binding and automatic unbinding on destruction.

---

## 3. Comprehensive Early-Warning Threat Detection Suite

The deterministic heuristic engine (`HeuristicFlowDetector`) and indicator engine (`IocExtractorEngine`) detect, track, and mitigate 27+ attack strategies close to time of detection:

| # | Strategy / Attack Vector | Heuristic & Trigger Criteria | Severity | Threat Tier | NIST CSF Code |
|---|---|---|---|---|---|
| 1 | **Command Injection / RCE** | Shell metacharacters (`; cat /etc/passwd`, `\| /bin/sh`, `$(whoami)`, etc.) | 9.4 | CRITICAL | NIST-RS.AN-3 |
| 2 | **Insecure Deserialization** | Java binary magic `0xACED0005`, `${jndi:`, `rO0AB`, `ysoserial` | 9.2 | CRITICAL | NIST-RS.AN-3 |
| 3 | **SQL Injection (SQLi)** | Canonical tautologies (`' OR '1'='1`, `UNION SELECT`, `SLEEP(`, `BENCHMARK(`) | 9.1 | CRITICAL | NIST-RS.AN-3 |
| 4 | **Server-Side Request Forgery (SSRF)** | Cloud metadata targets (`169.254.169.254`, `metadata.google.internal`) | 9.0 | CRITICAL | NIST-RS.AN-3 |
| 5 | **Rogue Cellular / IMSI Catcher** | 2G downgrade anomalies, silent SMS pings, StingRay identity probes | 8.9 | CRITICAL | NIST-RS.AN-3 |
| 6 | **Proximity Hardware Implant (EMF)** | Magnetometer normalized EMF > 5.0 (extreme near-field magnetic anomaly) | 8.9 | CRITICAL | NIST-RS.AN-3 |
| 7 | **TCP SYN Burst / Flood** | SYN packet burst rate >= 800 pkt/s | 8.8 | CRITICAL | NIST-RS.AN-3 |
| 8 | **Path & Directory Traversal** | Path escape sequences (`../../`, `..\..\`, `/etc/passwd`, `/etc/shadow`) | 8.7 | CRITICAL | NIST-RS.AN-3 |
| 9 | **Evil Twin / Rogue AP Interception** | 802.11 beacon anomaly, deauthentication flood, KARMA probe patterns | 8.6 | CRITICAL | NIST-RS.AN-3 |
| 10 | **Amplification & Reflection** | High-throughput UDP reflection (NTP 123, SSDP 1900, SNMP 161, Memcached) | 8.6 | CRITICAL | NIST-RS.AN-3 |
| 11 | **Network Spike / Traffic Surge** | Sudden sustained throughput surge >= 5 MB/s (hardware implant / exfil) | 8.5 | CRITICAL | NIST-RS.AN-3 |
| 12 | **Directional Wi-Fi / Yagi Antenna** | Measured / simulated Wi-Fi TOF > 120m threshold | 8.5 | CRITICAL | NIST-RS.AN-3 |
| 13 | **Application Slow Attack (Slowloris)** | Open sockets >= 400 with throughput < 64 B/s | 8.4 | CRITICAL | NIST-RS.AN-3 |
| 14 | **Wireless Packet Injection** | Radiotap headers and monitor mode probe frames | 8.3 | ELEVATED | NIST-DE.AE-2 |
| 15 | **RFID / NFC Relay Eavesdropping** | Proximity APDU sniffing, Mifare cracking, unauthorized NFC relays | 8.2 | ELEVATED | NIST-DE.AE-2 |
| 16 | **Cross-Site Scripting (XSS)** | Unencoded JS handlers (`<script>`, `javascript:`, `onerror=`, `<svg/onload=`) | 8.2 | ELEVATED | NIST-DE.AE-2 |
| 17 | **BLE ATT Protocol Sniffing** | Bluetooth Low Energy ATT/GATT attribute sniffing & enumeration | 8.1 | ELEVATED | NIST-DE.AE-2 |
| 18 | **Subdomain Enumeration / DNS Brute** | High-cadence DNS lookups or entropy >= 4.2 b/B on port 53 | 7.8 | ELEVATED | NIST-DE.AE-2 |
| 19 | **Phishing / Credential Harvester** | Credential harvest URLs (`login.php`, `verify-account`, Punycode `xn--`) | 7.6 | ELEVATED | NIST-DE.AE-2 |
| 20 | **Port Sweep + Policy Port Match** | Distinct ports >= 12 combined with Hikari policy port target | 7.4 | ELEVATED | NIST-DE.AE-2 |
| 21 | **802.11 Probe Request Tracking** | Client MAC sweep, probe request flood, BSSID mapping | 7.3 | ELEVATED | NIST-DE.AE-2 |
| 22 | **Banner Grabbing & Fingerprinting** | Service query probes (`SSH-2.0-`, `HEAD / HTTP/1.`, `Nmap`, `Nikto`, `Zgrab`) | 7.2 | ELEVATED | NIST-DE.AE-2 |
| 23 | **OSINT & Asset Discovery** | Scanner user-agents / probes (Shodan, Censys, Project Sonar, Nuclei) | 6.9 | ELEVATED | NIST-DE.AE-2 |
| 24 | **High-Entropy DNS Tunneling** | Port 53 payload >= 32 B with Shannon entropy >= 4.2 b/B | 6.8 | ELEVATED | NIST-DE.AE-2 |
| 25 | **Restricted Port Policy Match** | Target in Hikari 12-port restricted policy set (4444, 135, 445, 3389, etc.) | 6.5 | ELEVATED | NIST-DE.AE-2 |
| 26 | **Multi-Port Sweep (Nmap Recon)** | Distinct destination ports >= 12 | 6.2 | ELEVATED | NIST-DE.AE-2 |
| 27 | **Sensor Fault Injection / Malformed** | Non-finite (`NaN`/`Infinity`) or negative sensor values | 9.9 | SENSOR_FAULT | NIST-RS.MI-1 |
| 28 | **Baseline Nominal Flow** | Traffic within nominal operational heuristic baseline | 0.2–1.85 | BASELINE | NIST-DE.CM-1 |

---

## 4. Cryptographic Evidence Vault & Dual Signatures

- **Canonical Binary Payload (`canonicalSigningBytes`)**: Length-prefixed binary serialization (`SAKI-VERDICT-SCHEMA-V2`) covering all 20 verdict fields, preventing delimiter collisions, floating-point ambiguity, and truncation attacks.
- **Fail-Closed Hardware HMAC-SHA256**: Uses `AndroidKeyStore` with dedicated domain separation (`DOMAIN_VERDICT_V1`, `DOMAIN_REPORT_V1`).
- **Portable ECDSA P-256 Signatures**: Generates DER-encoded ECDSA P-256 signatures (`DOMAIN_REPORT_PORTABLE_ECDSA_P256_V1`) verifiable on any standard external runtime without Keystore access.
- **Automated Retention & Storage Bounds (`EvidenceBoundsPolicy`)**: Enforces 4 KB text limits, 16 KB IOC limits, and configurable row retention (50 to 2,000 verdicts, default 500).
