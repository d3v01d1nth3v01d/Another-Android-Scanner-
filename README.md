# Another Android Scanner — SAKI Telemetry

**SAKI** (*Security Automation Knowledge Implementation*, package `com.saki.telemetry`) is a non-root Android network telemetry, heuristic flow detection, Indicator of Compromise (IoC) extraction, and tamper-evident evidence-reporting application built with Kotlin, Jetpack Compose, Room, and Android Keystore.

> **Project Status:** Active pre-1.0 development. Core telemetry persistence, heuristic flow analysis, batch simulation, IoC extraction, cryptographic evidence signing, and the 4-screen Compose console are implemented. Live non-root telemetry ingestion, instrumented Keystore tests, and signed release artifacts are tracked on the [Roadmap](#roadmap).

---

## Core Capabilities

* **Heuristic Flow Detection & Simulation:** Evaluates network flow telemetry through `FlowDetector`, `HeuristicFlowDetector`, and `CoreKernelOrchestrator`, with repeatable background workload execution via `BatchSimulationRunner`, `SakBatchSimulationController`, and `SakiWorkerFactory`.
* **Bounded IoC Extraction:** Extracts and validates Indicators of Compromise using `IocExtractorEngine` under strict input and retention constraints enforced by `EvidenceBoundsPolicy`.
* **Tamper-Evident Evidence & Provenance:** Protects local secrets via `SakCryptoVault`, signs telemetry records with hardware-backed HMACs (`AndroidKeystoreHmacSigner` / `EvidenceSigner`), tracks artifact lineage with `SakProvenance`, and watermarks exported reports via `ReportWatermarker`.
* **Local Persistence & Preferences:** Stores telemetry entities locally using Room (`SakiDatabase`, `BaseTelemetryDao`, `TelemetryDao`, `TelemetryEntities`, `TelemetryRepository`) alongside user settings in `AppPreferencesRepository` and App Startup initialization in `SakiStartupInitializers`.
* **Four-Screen Security Console:**
  * **Network (`NetworkScreen`):** Active flow inspection, telemetry summaries, and simulation controls.
  * **Audit (`AuditScreen`):** Cryptographic evidence verification, provenance inspection, and watermarked export controls.
  * **Compliance (`ComplianceScreen`):** Policy checks and `EvidenceBoundsPolicy` conformance status.
  * **Incident Journal (`IncidentJournalScreen`):** Chronological incident log and extracted IoC findings review.

---

## Repository Architecture

```text
Another-Android-Scanner-/
├── .editorconfig
├── .github/
│   ├── dependabot.yml                    # Automated Gradle & GitHub Actions update policy
│   └── workflows/
│       ├── android-ci.yml                # Automated build, ktlint, lint, and unit-test CI
│       ├── dependency-review.yml         # PR dependency vulnerability & license gate
│       └── dependabot-auto-merge.yml     # Controlled auto-merge for vetted patch updates
├── app/
│   ├── build.gradle.kts                  # App module Gradle config (SDK levels, build types, ktlint)
│   ├── proguard-rules.pro                # R8 / ProGuard keep rules
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── java/com/saki/telemetry/
│       │   │   ├── MainActivity.kt
│       │   │   ├── SakiApplication.kt
│       │   │   ├── core/                 # AndroidKeystoreHmacSigner, EvidenceBoundsPolicy,
│       │   │   │                         # EvidenceSigner, IocExtractorEngine, SakCryptoVault, SakProvenance
│       │   │   ├── data/                 # AppPreferencesRepository, BaseTelemetryDao, SakiDatabase,
│       │   │   │                         # TelemetryDao, TelemetryEntities, TelemetryRepository
│       │   │   ├── engine/               # BatchSimulationRunner, CoreKernelOrchestrator, FlowDetector,
│       │   │   │                         # HeuristicFlowDetector, NetworkModels,
│       │   │   │                         # SakBatchSimulationController, SakiWorkerFactory
│       │   │   ├── reporting/            # ReportWatermarker
│       │   │   ├── startup/              # SakiStartupInitializers
│       │   │   └── ui/                   # SakiAppShell, SakiViewModel, components/, screens/, theme/
│       │   └── res/                      # Launcher icons, custom fonts (Inter, JetBrains Mono, Space Grotesk)
│       └── test/
│           ├── java/com/saki/telemetry/
│           │   ├── core/                 # EvidenceBoundsPolicyTest, IocExtractorEngineTest, SakCryptoVaultTest
│           │   ├── data/                 # AppPreferencesRepositoryTest, TelemetryPersistenceTest
│           │   ├── engine/               # HeuristicFlowDetectorTest, SakBatchSimulationWorkerTest,
│           │   │                         # SerializationRoundTripTest
│           │   └── startup/              # AppStartupInitializerTest
│           └── resources/
│               └── robolectric.properties
├── gradle/
│   ├── libs.versions.toml                # Centralized dependency & plugin version catalog
│   └── wrapper/
├── build.gradle.kts
├── gradle.properties
├── settings.gradle.kts
├── SECURITY.md                           # Vulnerability disclosure & security architecture policy
└── README.md
