# Saki Telemetry (`com.saki.telemetry`)

**Saki Telemetry** is a local Android **threat-detection simulation and Kotlin heuristic-engine demonstrator** built with Jetpack Compose, Room, WorkManager, and Android Keystore HMAC-SHA256 signing.

> **Scope & Transparency Notice — Simulated Telemetry Only**
>
> Saki Telemetry is **not** a live Android network packet sniffer, VPN firewall, or hardware sensor monitor. `AndroidManifest.xml` intentionally declares **zero network-capture or hardware-sensor permissions**. Every flow shown in the UI, batch benchmark, and exported report is synthetically generated or user-entered inside the app to demonstrate deterministic heuristic rules, background WorkManager execution, Room persistence/retention, and Android Keystore HMAC-SHA256 signing.

---

## Simulated vs. Collected Capabilities

| Area | Current Status | Notes |
|---|---|---|
| **Network Traffic Input** | **Simulated** | Synthetic preset probes, custom flow composer, and 33/33/33/1 batch generator. No `VpnService`, pcap capture, or socket tapping. |
| **Sensor Telemetry (Wi-Fi TOF / EMF)** | **Simulated / Untrusted Input** | Treated strictly as untrusted numeric input. Non-finite (`NaN`/`Infinity`) or negative TOF values are classified as `ThreatTier.SENSOR_FAULT` with validation warnings. |
| **Detection Engine** | **Kotlin Heuristics** | `HeuristicFlowDetector` (implements `FlowDetector`) evaluates bounded inputs, Shannon entropy (64 KB cap), marker prefixes (4 KB cap), and Hikari restricted port policy. There is no Rust/JNI native bridge. |
| **Evidence Signing** | **Real (`AndroidKeyStore` HMAC-SHA256)** | `AndroidKeystoreHmacSigner` generates non-exportable HMAC-SHA256 keys in `AndroidKeyStore`, supports real key rotation (`saki_evidence_hmac_v1`, `v2`, …), and verifies signatures in constant time. In non-Keystore JVM test hosts it falls back transparently to `InMemoryHmacSigner` and labels the backend honestly. |
| **Database Encryption / TLS** | **Not Implemented** | Room SQLite (`saki_telemetry_vault.db`) is stored in app-private storage (`allowBackup="false"`) without SQLCipher encryption. There is no remote TLS endpoint or TLS certificate pinning. |
| **Background Batch Execution** | **Real (`WorkManager`)** | `SakBatchSimulationWorker` executes the full 1K / 10K / 100K batch via `SakiWorkerFactory`, publishes `WorkInfo` progress, persists results, and supports cancellation and recovery. |
| **Storage Safety & Retention** | **Real (Room Parameterized + Retention)** | Room bound parameters protect against SQL injection without lexically rewriting evidence. `EvidenceBoundsPolicy` enforces UTF-8 byte caps, valid bounded IOC JSON, and automatic pruning (500 verdict rows / 7-day max age, 50 simulation runs). |

---

## Package Architecture

```text
app/src/main/java/com/saki/telemetry/
├── SakiApplication.kt                  # Manual AppContainer + WorkManager Configuration.Provider
├── MainActivity.kt                     # Edge-to-edge Compose entry point
├── core/
│   ├── EvidenceSigner.kt               # EvidenceSigner interface + JVM InMemoryHmacSigner
│   ├── AndroidKeystoreHmacSigner.kt    # AndroidKeyStore non-exportable HMAC-SHA256 signer
│   ├── SakCryptoVault.kt               # Active key rotation, signing/verification, simulated alert state
│   ├── EvidenceBoundsPolicy.kt         # Non-mutating UTF-8 caps, valid bounded IOC JSON, export escaping
│   ├── IocExtractorEngine.kt           # 64 KB-capped IOC extraction with strict IPv4 octet validation
│   └── SakProvenance.kt                # Build/engine metadata constants and pure SHA-256/hex utilities
├── engine/
│   ├── FlowDetector.kt                 # Detector interface
│   ├── HeuristicFlowDetector.kt        # Validated Kotlin heuristic rule engine + Shannon entropy
│   ├── NetworkModels.kt                # FlowTelemetryPayload, FlowAnomalyVerdict, AuditProgressState, HikariPolicy
│   ├── CoreKernelOrchestrator.kt       # Coordinates detector, IOC enrichment, vault signing, and Room writes
│   ├── BatchSimulationRunner.kt        # Pure cooperative-cancellable 33/33/33/1 synthetic runner
│   ├── SakBatchSimulationController.kt # WorkManager unique-work controller + SakBatchSimulationWorker
│   └── SakiWorkerFactory.kt            # Explicit dependency injection for SakBatchSimulationWorker
├── data/
│   ├── SakiDatabase.kt                 # Room database (exportSchema = true -> app/schemas/)
│   ├── TelemetryEntities.kt            # Indexed VerdictEntity, SimulationRunEntity, GovernanceControlEntity
│   ├── TelemetryDao.kt                 # Parameterized queries + age/row-count retention pruning
│   └── TelemetryRepository.kt          # Domain mapping, bounds enforcement, retention pruning
├── reporting/
│   └── ReportWatermarker.kt            # HMAC-SHA256 signed plain-text export + demo watermark overlay
└── ui/
    ├── SakiViewModel.kt
    ├── SakiAppShell.kt
    ├── components/TelemetryComponents.kt
    ├── screens/{NetworkScreen,AuditScreen,ComplianceScreen,IncidentJournalScreen}.kt
    └── theme/{Color,Theme,Type}.kt
```

---

## Build, Test & CI

### Prerequisites
- **JDK 21** (Temurin / OpenJDK 21 recommended; compatible with Gradle 9.3.1 & AGP 9.0.1)
- **Android SDK** with platform **API 35** (`compileSdk = 35`, `minSdk = 26`, `targetSdk = 35`)

### Local Commands

```bash
# Run all JVM, Robolectric, Room persistence, and WorkManager unit tests
./gradlew :app:testDebugUnitTest

# Run Android Lint checks
./gradlew :app:lintDebug

# Build debug APK
./gradlew :app:assembleDebug
```

### Continuous Integration
GitHub Actions workflow [`.github/workflows/android-ci.yml`](.github/workflows/android-ci.yml) validates the Gradle 9.3.1 wrapper checksum, runs `./gradlew :app:testDebugUnitTest`, `./gradlew :app:lintDebug`, and `./gradlew :app:assembleDebug` on every push and pull request targeting `main`.

### Room Schema Snapshots & Migrations
`SakiDatabase` sets `exportSchema = true` and KSP exports schema JSON files into `app/schemas/` on compile. Before incrementing `SakProvenance.SCHEMA_VERSION` beyond `1`:
1. Commit the generated `app/schemas/com.saki.telemetry.data.SakiDatabase/1.json` snapshot.
2. Add an explicit Room `Migration(1, 2)` and verify it with `MigrationTestHelper` in unit/instrumented tests.

---

## Known Limitations
- **Simulated inputs only:** If you later expand this repository into a real Android telemetry scanner, define an explicit threat model and authorized data source (e.g., Android `VpnService` or `NetworkStatsManager`) in a separate collection layer behind `FlowDetector`.
- **No SQLite file encryption:** `SakiDatabase` uses standard Android app-private SQLite without SQLCipher; verdicts are integrity-protected via Keystore HMAC-SHA256 signatures, not encrypted at rest.
- **Offline verification:** Exported text reports carry an HMAC-SHA256 signature tied to the device's `AndroidKeyStore` key; because symmetric HMAC keys never leave the device, signatures verify locally on the originating device rather than publicly by third parties (public verification would require an asymmetric Android Keystore ECDSA key pair + exported public key).
