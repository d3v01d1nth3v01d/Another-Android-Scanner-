# Another Android Scanner (SAKI Telemetry)

**SAKI** (*Security Automation Knowledge Implementation*) — a non-root Android network telemetry, heuristic flow detection, IoC extraction, and cryptographically signed evidence-reporting application (`com.saki.telemetry`).

> **Status:** Active development (Kotlin / Android telemetry core, batch simulation engine, local cryptographic signing, and 4-screen UI implemented; see [Roadmap](#roadmap) for upcoming live-probing and integration milestones).

---

## Core Capabilities

- **Heuristic Flow Detection & Simulation:** Evaluates network flow models via `FlowDetector`, `HeuristicFlowDetector`, and `CoreKernelOrchestrator`, with repeatable workload testing through `BatchSimulationRunner`, `SakBatchSimulationController`, and `SakiWorkerFactory`.
- **Indicator of Compromise (IoC) Extraction:** Extracts and validates indicators using `IocExtractorEngine` under strict payload limits enforced by `EvidenceBoundsPolicy`.
- **Tamper-Evident Evidence & Provenance:** Protects local artifacts via `SakCryptoVault`, signs telemetry records with `AndroidKeystoreHmacSigner` / `EvidenceSigner`, tracks lineage via `SakProvenance`, and marks exports via `ReportWatermarker`.
- **Local Persistence:** Stores telemetry records locally through `SakiDatabase`, `TelemetryDao`, `TelemetryEntities`, and `TelemetryRepository`.
- **Four-Screen Security Console:**
  - **Network (`NetworkScreen`):** Flow inspection and active telemetry monitoring.
  - **Audit (`AuditScreen`):** Evidence verification, provenance review, and export controls.
  - **Compliance (`ComplianceScreen`):** Policy checks and evidence-bounds compliance status.
  - **Incident Journal (`IncidentJournalScreen`):** Chronological incident log and findings review.

---

## Repository Architecture

```text
Another-Android-Scanner/
├── .github/workflows/
│   └── android-ci.yml                  # Automated build & unit-test CI workflow
├── app/
│   ├── build.gradle.kts                # App module Gradle configuration
│   ├── proguard-rules.pro              # R8 / ProGuard keep rules
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── java/com/saki/telemetry/
│       │   │   ├── MainActivity.kt
│       │   │   ├── SakiApplication.kt
│       │   │   ├── core/               # Crypto vault, Keystore HMAC signer, provenance, bounds, IoC engine
│       │   │   ├── data/               # Local database, DAO, entities, repository
│       │   │   ├── engine/             # Flow detector, kernel orchestrator, batch simulation, worker factory
│       │   │   ├── reporting/          # ReportWatermarker
│       │   │   └── ui/                 # SakiAppShell, SakiViewModel, components, screens, theme
│       │   └── res/                    # Adaptive icons, custom fonts (Inter, JetBrains Mono, Space Grotesk)
│       └── test/
│           ├── java/com/saki/telemetry/
│           │   ├── core/               # EvidenceBoundsPolicyTest, IocExtractorEngineTest, SakCryptoVaultTest
│           │   ├── data/               # TelemetryPersistenceTest
│           │   └── engine/             # HeuristicFlowDetectorTest, SakBatchSimulationWorkerTest, SerializationRoundTripTest
│           └── resources/
│               └── robolectric.properties
├── gradle/
│   ├── libs.versions.toml              # Centralized dependency version catalog
│   └── wrapper/
├── build.gradle.kts
├── settings.gradle.kts
├── SECURITY.md                         # Vulnerability disclosure & security architecture policy
└── README.md
```

---

## Requirements

> Replace `[VERIFY]` placeholders with the exact values from `app/build.gradle.kts` and `gradle/libs.versions.toml`.

- **JDK:** `[VERIFY — e.g., JDK 17]`
- **Android SDK:** `compileSdk [VERIFY]` | `targetSdk [VERIFY]` | `minSdk [VERIFY]`
- **Build Tool:** Included Gradle Wrapper (`./gradlew`)
- **Device Permissions:** Non-root execution (`[VERIFY declared permissions in app/src/main/AndroidManifest.xml]`)

---

## Build & Test

Run all commands from the repository root:

```bash
# Make Gradle wrapper executable (Linux / macOS / Termux)
chmod +x gradlew

# Run all JVM & Robolectric unit tests
./gradlew testDebugUnitTest

# Assemble debug APK
./gradlew assembleDebug

# Run lint checks (if enabled in app/build
