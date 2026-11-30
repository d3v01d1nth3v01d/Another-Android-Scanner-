# Saki Telemetry (`com.saki.telemetry`)

**Saki Telemetry** (*Another Android Scanner*) is a local Android **threat-detection simulation, heuristic rule engine, evidence-signing, and governance demonstrator** built on a modernized **Gradle 9.9.3 / AGP 9.5.3 / Kotlin 2.4.21** multi-module architecture with Jetpack Compose, Room 2.8.5, Preferences DataStore 1.3.0, WorkManager 2.12.0, Jetpack App Startup, Baseline Profiles, and Android Keystore HMAC-SHA256 signing.

> **Architecture & Operational Stage Notice**
>
> Saki Telemetry operates under a strictly tiered, least-privilege 3-Stage security architecture:
> - **Stage 0 (Default - Zero Permissions)**: Purely isolated, deterministic heuristic simulation and cryptographic evidence demonstrator with zero runtime permissions required.
> - **Stage 1 (Opt-In - Network & Sensory Telemetry)**: Local-only TUN inspection loop (`VpnService`), hardware magnetometer EMF sensing (`<=200Hz`, zero runtime permissions), and SHA-256 tamper-evident PCAP flight recorder slices (`filesDir/captures/`).
> - **Stage 2 (Opt-In - Elevated Shizuku Diagnostic Bridge)**: Privileged read-only socket table audits over isolated AIDL UserService running in `app_process` (UID 2000).
>
> Saki Telemetry is equipped with an expanded early-warning heuristic detection engine tracking 27+ attack vectors (port sweeps, SQLi, XSS, RCE, SSRF, path traversal, deserialization, SYN floods, Slowloris, reflection amplification, network spikes, wireless rogue APs, BLE ATT sniffing, NFC relays, and rogue cellular IMSI catchers).

> **Security, Privacy & Exclusive Authoring Policy**
>
> This repository is a private, closed-authoring project maintained exclusively by `@d3v01d1nth3v01d` and owner-supervised project AI/API workflows. Unsolicited third-party pull requests and external dependency-PR bots are prohibited. See [`SECURITY.md`](SECURITY.md) and [`.github/CODEOWNERS`](.github/CODEOWNERS).

---

## Working Features

### 1. Threat Simulation & Deterministic Heuristic Engine (`:core:engine`, `:core:model`)
- **8 Preset Synthetic Flow Probes**: Normal HTTPS (`BASE`), Port Sweep (`ELEV`), Restricted Hikari Port 4444 (`ELEV`), High-Entropy DNS Tunnel (`ELEV`), SYN Flood Burst (`CRIT`), Deserialization / JNDI Marker (`CRIT`), Simulated Wi-Fi TOF >120 m (`CRIT`), and Sensor `NaN` Fault (`FAULT`).
- **Custom Flow Composer**: Interactive dialog in `NetworkScreen` allowing custom source/destination IPs, port, protocol (`TCP`/`UDP`/`ICMP`/`OTHER`), payload text, SYN rate, distinct ports touched, Wi-Fi TOF reading, and simulated sensor `NaN` injection.
- **Untrusted Input Validation & Bounds**: `HeuristicFlowDetector` normalizes and clamps out-of-range ports, negative counters, invalid protocols, oversized payloads (64 KB entropy cap, 4 KB marker preview cap), and treats non-finite (`NaN`/`Infinity`) or negative TOF values as `ThreatTier.SENSOR_FAULT` with explicit validation warnings.
- **Shannon Entropy & Restricted-Port Policy**: Deterministic byte-frequency Shannon entropy computation and 12-rule `HikariPolicy` restricted-port catalog (Telnet, MS-RPC, NetBIOS, SMB, MSSQL, RDP, Metasploit-C2, VNC, Redis, Hikari-Admin, Tor/OrPort, MongoDB).
- **Bounded IOC Extraction (`IocExtractorEngine`)**: Gated at severity >= 7.0 or sensor fault (64 KB payload cap), extracting endpoint tuples, Hikari port flags, deserialization/JNDI gadgets, strict octet-validated embedded IPv4 addresses, SYN flood / Wi-Fi TOF / fault indicators, and SHA-256 64 KB digests.

### 2. Cryptographic Evidence Integrity & Vault State (`:core:security`, `:core:model`)
- **Hardware-Backed HMAC-SHA256 Signing (`AndroidKeystoreHmacSigner`)**: Generates non-exportable HMAC-SHA256 keys inside `AndroidKeyStore` (`saki_evidence_hmac_v1`, `v2`, …), derives non-secret key IDs, verifies verdict and report signatures in constant time (`MessageDigest.isEqual`), and falls back transparently to `InMemoryHmacSigner` on non-Keystore JVM test hosts.
- **Key Rotation & Simulated Escalation (`SakCryptoVault`)**: Supports manual operator key rotation, automatic rotation on critical (>= 9.5) or sensor-fault escalations (`NOMINAL` -> `ELEVATED_WATCH` -> `SIMULATED_LOCKDOWN`), lockdown recovery, and historical signature verification across rotated key aliases.

### 3. Durable Background Batch Simulation (`:core:work`, `:core:engine`)
- **WorkManager Batch Audit (`SakBatchSimulationController`, `SakBatchSimulationWorker`)**: Executes deterministic 33% Baseline / 33% Elevated / 33% Critical / 1% Sensor Fault synthetic workloads (**1K**, **10K**, or **100K** flows) inside a `CoroutineWorker` wired via explicit `SakiWorkerFactory` DI (default WorkManager auto-initializer disabled).
- **Live Progress, Assertions & Cooperative Cancellation**: Streams real-time `WorkInfo` progress (throughput in flows/sec, duration, per-bucket assertion pass rates), persists 4 representative highlight verdicts + full `SimulationRunRecord` history, and supports clean user cancellation without persisting incomplete runs.

### 4. Local Persistence, Retention & Settings Isolation (`:core:data`, `:app`)
- **Room 2.8.5 Telemetry Vault (`SakiDatabase`)**: Parameterized SQLite storage (`saki_telemetry_vault.db`, `allowBackup="false"`) backed by a sealed `TelemetryEntity` hierarchy, type-safe generic `BaseTelemetryDao<T>`, and specialized `VerdictDao`, `SimulationRunDao`, and `GovernanceControlDao` — preserving raw SQL-like forensic strings verbatim without lexical rewriting.
- **Bounded Storage & Automatic Retention (`EvidenceBoundsPolicy`)**: UTF-8 safe code-point truncation (4 KB text field cap), valid bounded IOC JSON serialization (16 KB cap), configurable max retained verdicts (50–2,000 rows, default 500), 7-day age pruning, and 50-run history cap.
- **Isolated Preferences DataStore (`AppPreferencesRepository`)**: Stores persistent UI and retention settings (`saki_app_settings.preferences_pb`) with `ReplaceFileCorruptionHandler` fallback, separated from the Room vault and configurable live via `SettingsSheetContent`.
- **Jetpack App Startup (`SakiStartupInitializers`)**: Deterministic single-provider startup dependency graph (`AppPreferencesInitializer`, `TelemetryDatabaseInitializer`, `CryptoVaultInitializer` -> `AppContainerInitializer`).

### 5. Adaptive Compose UI, Governance & Signed Reporting (`:app`, `:core:engine`)
- **4-Tab Adaptive Material3 Interface (`SakiAppShell`)**: Automatically switches between `NavigationBar` (phones) and `NavigationRail` (>= 720 dp tablets/foldables) with edge-to-edge rendering:
  1. **Network (`NetworkScreen`)**: Vault security status banner, preset probe chips, custom flow composer, and live verdict stream with clickable forensic detail bottom sheet (`VerdictForensicSheetContent`) including on-demand HMAC verification.
  2. **Audit (`AuditScreen`)**: 1K / 10K / 100K workload selector, WorkManager batch launcher/abort controls, live bucket pass-rate tiles, and persisted run history.
  3. **Governance (`ComplianceScreen`)**: Local GRC checklist (`PSEC-01` through `PSEC-05`, persisted toggle state), readiness progress bar, governance review cadence schedule, and Hikari restricted-port policy reference.
  4. **Journal (`IncidentJournalScreen`)**: Filterable persisted verdict history (`All`, `Critical+`, `Fault Input`, `Restricted Port`), storage bounds telemetry stats, clear journal, and report export.
- **HMAC-Signed Plain-Text Report Export (`EvidenceReportBuilder`, `ReportWatermarker`)**: Neutralizes CR/LF and control characters for single-line export safety, caps reports to the 25 most recent verdicts, appends a verifiable HMAC-SHA256 signature footer, dispatches via Android `ACTION_SEND`, and renders a toggleable diagonal `SIMULATED TELEMETRY` Canvas watermark overlay (`SakSecurityWatermarkOverlay`).

### 6. Build, Performance, Security & Reproducibility Tooling (`build-logic/`, `:baselineprofile`, `Dockerfile`, `.github/`)
- **Gradle 9.9.3 + AGP 9.5.3 + Kotlin 2.4.21**: Configuration Cache, Build Cache, parallel execution, type-safe project accessors, AGP 9 built-in Kotlin, and Room 2.8.5 Gradle Plugin relocatable schema export (`core/data/schemas/.../1.json`).
- **R8 Full Mode & Baseline Profiles**: Release builds enforce R8 full mode (`android.enableR8.fullMode=true`), `-repackageclasses 'o'`, resource shrinking, PNG crunching, `vcsInfo.include = false`, `dependenciesInfo.includeInApk = false`, `androidx.profileinstaller`, `ReportDrawn()`, and `:baselineprofile` macrobenchmark/profile generation.
- **Security, Anti-Leak CI & Containerized Build**: Exclusive `@d3v01d1nth3v01d` ownership (`SECURITY.md`, `.github/CODEOWNERS`), zero-default-permission CI with `persist-credentials: false`, forbidden-file and secret-pattern hygiene gate, zero external build telemetry (`--no-scan`, `DEVELOCITY_INJECTION_ENABLED=false`), and a non-root `Dockerfile` + `.dockerignore` with canonical `$PATH`/`JAVA_HOME`/`ANDROID_HOME`.

---

## Build & Toolchain Inventory

| Component | Version / Configuration | Location |
|---|---|---|
| **Gradle Wrapper** | `9.9.3` (SHA-256 verified distribution + wrapper JAR) | [`gradle/wrapper/gradle-wrapper.properties`](gradle/wrapper/gradle-wrapper.properties) |
| **Android Gradle Plugin (AGP)** | `9.5.3` (built-in Kotlin, typed DSL, R8 Full Mode) | [`gradle/libs.versions.toml`](gradle/libs.versions.toml) |
| **Kotlin / KSP** | Kotlin `2.4.21` / KSP `2.3.14` | [`gradle/libs.versions.toml`](gradle/libs.versions.toml) |
| **SDK Targets** | `compileSdk` `37.1`, `targetSdk` `36`, `minSdk` `26`, Build Tools `36.0.0`, JDK `21` (Java `17` bytecode) | [`gradle/libs.versions.toml`](gradle/libs.versions.toml) |
| **Jetpack Compose** | Compose BOM `2026.11.01` (UI `1.13.0`, Material3 `1.5.0`), Navigation Compose `2.10.2`, Activity Compose `1.13.0`, Lifecycle `2.11.1` | [`build-logic/`](build-logic/README.md) |
| **Persistence & Background** | Room `2.8.5` (`androidx.room` plugin), DataStore `1.3.0`, WorkManager `2.12.0`, App Startup `1.2.0` | [`core/data/`](core/data/README.md), [`core/work/`](core/work/README.md) |
| **Serialization & Coroutines** | `kotlinx-serialization-json` `1.13.0`, `kotlinx-coroutines` `1.11.0` | [`gradle/libs.versions.toml`](gradle/libs.versions.toml) |
| **Testing & Profiling** | JUnit `4.13.2`, Robolectric `4.18.1` (SDK 36), Baseline Profile `1.5.0`, ProfileInstaller `1.4.1`, LeakCanary `2.14` (debug) | [`gradle/libs.versions.toml`](gradle/libs.versions.toml) |
| **Caching & Execution Flags** | `org.gradle.configuration-cache=true`, `org.gradle.caching=true`, `org.gradle.parallel=true`, `org.gradle.vfs.watch=true`, `TYPESAFE_PROJECT_ACCESSORS` | [`gradle.properties`](gradle.properties), [`settings.gradle.kts`](settings.gradle.kts) |

---

## Multi-Module Architecture Inventory

The project uses a strict, **acyclic multi-module DAG** with **Dependency Inversion** (`TelemetryStore` in `:core:model`) so pure-JVM domain logic compiles and tests without Android SDK or Room/KSP overhead:

```text
                    ┌──────────────────────┐        ┌──────────────────────┐
                    │   :baselineprofile   │───────▶│         :app         │
                    │  (com.android.test)  │        │  Compose UI, Startup │
                    └──────────────────────┘        └────┬─────┬─────┬─────┘
                                                         │     │     │
                                         ┌───────────────┘     │     └───────────────┐
                                         ▼                     ▼                     ▼
                                 ┌───────────────┐     ┌───────────────┐     ┌───────────────┐
                                 │  :core:work   │     │  :core:data   │     │:core:security │
                                 │ (Android Lib) │     │ (Android Lib) │     │ (Android Lib) │
                                 │  WorkManager  │     │Room+KSP+Store │     │AndroidKeyStore│
                                 └───────┬───────┘     └───────┬───────┘     └───────┬───────┘
                                         │                     │                     │
                                         ▼                     │                     │
                                 ┌───────────────┐             │                     │
                                 │ :core:engine  │◄────────────┼─────────────────────┘
                                 │  (Pure JVM)   │             │
                                 │ Heuristics,   │             │
                                 │ IOC, Runner,  │             │
                                 │ ReportBuilder │             │
                                 └───────┬───────┘             │
                                         │                     │
                                         ▼                     ▼
                                 ┌─────────────────────────────────────────┐
                                 │              :core:model                │
                                 │               (Pure JVM)                │
                                 │ Models, TelemetryStore, SakCryptoVault, │
                                 │ EvidenceSigner, EvidenceBoundsPolicy    │
                                 └─────────────────────────────────────────┘
```

| Module | Type | Main / Test Files | Convention Plugins | Key Contents |
|---|---|---|---|---|
| [`build-logic/`](build-logic/README.md) | Composite Build | 6 / 0 | `kotlin-dsl` | `saki.jvm.library`, `saki.android.library`, `saki.android.application`, `saki.android.compose`, `saki.android.room` |
| [`:core:model`](core/model/README.md) | Pure JVM | 6 / 2 | `saki.jvm.library`, `kotlin-serialization` | `NetworkModels`, `TelemetryStore`, `SakCryptoVault`, `EvidenceSigner`, `EvidenceBoundsPolicy`, `SakProvenance` |
| [`:core:engine`](core/engine/README.md) | Pure JVM | 6 / 5 | `saki.jvm.library` | `FlowDetector`, `HeuristicFlowDetector`, `IocExtractorEngine`, `CoreKernelOrchestrator`, `BatchSimulationRunner`, `EvidenceReportBuilder` |
| [`:core:security`](core/security/README.md) | Android Library | 1 / 2 | `saki.android.library` | `AndroidKeystoreHmacSigner` + Keystore/fallback tests |
| [`:core:data`](core/data/README.md) | Android Library | 6 / 2 | `saki.android.library`, `saki.android.room`, `kotlin-serialization` | `SakiDatabase`, `BaseTelemetryDao`, `TelemetryDao`, `TelemetryEntities`, `TelemetryRepository`, `AppPreferencesRepository`, exported `1.json` schema |
| [`:core:work`](core/work/README.md) | Android Library | 2 / 1 | `saki.android.library` | `SakBatchSimulationController`, `SakBatchSimulationWorker`, `SakiWorkerFactory`, `consumer-rules.pro` |
| [`:app`](app/README.md) | Android App | 15 / 3 | `saki.android.application`, `saki.android.compose`, `androidx.baselineprofile`, `kotlin-serialization` | `SakiApplication`, `SakiStartupInitializers`, `MainActivity`, `SakiViewModel`, `SakiAppShell`, 4 screens, `SettingsSheetContent`, `ReportWatermarker` |
| [`:baselineprofile`](baselineprofile/README.md) | Android Test | 2 / 0 | `com.android.test`, `androidx.baselineprofile` | `BaselineProfileGenerator`, `StartupBenchmarks` |

---

## Simulated vs. Real Capabilities Matrix

| Area | Current Status | Notes |
|---|---|---|
| **Network Traffic Input** | **Simulated** | Synthetic preset probes, custom flow composer, and 33/33/33/1 batch generator. No `VpnService`, pcap capture, or socket tapping. |
| **Sensor Telemetry (Wi-Fi TOF / EMF)** | **Simulated / Untrusted Input** | Treated strictly as untrusted numeric input; non-finite or negative TOF triggers `ThreatTier.SENSOR_FAULT`. |
| **Detection Engine** | **Real (Pure-JVM Kotlin Heuristics)** | `HeuristicFlowDetector` + `IocExtractorEngine` in `:core:engine`. |
| **Evidence Signing** | **Real (`AndroidKeyStore` HMAC-SHA256)** | Hardware/OS Keystore non-exportable keys with rotation & constant-time verification (`InMemoryHmacSigner` fallback on JVM test hosts). |
| **Persistence & Preferences** | **Real (Room 2.8.5 + DataStore 1.3.0)** | App-private SQLite (`allowBackup="false"`, no SQLCipher file encryption) + isolated corrupted-safe Preferences DataStore. |
| **Background Batch Execution** | **Real (`WorkManager` 2.12.0)** | Durable `CoroutineWorker` with explicit `SakiWorkerFactory` DI, `WorkInfo` progress, and cancellation. |

---

## Build, Test, Container & CI Commands

### Prerequisites
- **JDK 21** (Temurin / OpenJDK 21)
- **Android SDK**: `platforms;android-37.1`, `build-tools;36.0.0`, `platform-tools`

### Local Gradle Commands
```bash
# Fast pure-JVM domain & heuristic engine unit tests (zero Android SDK / Robolectric)
./gradlew :core:model:test :core:engine:test --no-scan

# Full Android module & app unit tests (Keystore, Room, DataStore, WorkManager, Startup, ViewModel)
./gradlew :core:security:testDebugUnitTest :core:data:testDebugUnitTest :core:work:testDebugUnitTest :app:testDebugUnitTest --no-scan

# Run Android Lint across :app and all library dependencies
./gradlew :app:lintDebug --no-scan

# Assemble Debug APK and verify R8 Full-Mode Release build
./gradlew :app:assembleDebug :app:assembleRelease --no-scan
```

### Reproducible Containerized Build (`Dockerfile`)
The hardened non-root [`Dockerfile`](Dockerfile) establishes canonical `JAVA_HOME`, `ANDROID_HOME`, and `$PATH` ordering (with [`.dockerignore`](.dockerignore) excluding `.git/`, secrets, keystores, and captures):
```bash
docker build --target verify -t saki-telemetry-verify .
docker run --rm saki-telemetry-verify
```

### Continuous Integration & Security Hygiene
[`.github/workflows/android-ci.yml`](.github/workflows/android-ci.yml) runs with zero default token scopes (`permissions: {}`), `persist-credentials: false`, and external build telemetry disabled (`--no-scan`, `DEVELOCITY_INJECTION_ENABLED=false`):
1. **Security & Leak Hygiene**: Verifies `SECURITY.md` and `.github/CODEOWNERS` governance, blocks forbidden secret/capture/keystore files, scans tracked files for secret patterns, and validates the Gradle `9.9.3` wrapper checksum.
2. **Build, Lint & Unit Tests**: Runs pure-JVM tests, Android Robolectric tests across all modules, transitive Android Lint, Debug APK assembly, and R8 Full-Mode Release verification.

---

## Known Limitations
- **Simulated inputs only:** Expanding to live telemetry requires an explicit threat model and authorized Android data source (e.g., `VpnService` or `NetworkStatsManager`) behind `:core:engine`'s `FlowDetector`.
- **No SQLite file encryption:** `SakiDatabase` relies on Android app-private storage (`allowBackup="false"`) and Keystore HMAC integrity signatures rather than SQLCipher encryption at rest.
- **Device-local signature verification:** Because symmetric HMAC-SHA256 keys never leave `AndroidKeyStore`, exported report signatures verify locally on the originating device rather than publicly by third parties.
