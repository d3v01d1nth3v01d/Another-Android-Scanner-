# `:core:model` — Pure-JVM Domain Contracts, Crypto Vault & Bounds Policy

Pure-JVM Kotlin library (`saki.jvm.library`, `kotlin-serialization`) with **zero Android SDK dependency**.

## Responsibilities
- **Telemetry & Policy Models (`NetworkModels.kt`)**: `ThreatTier`, `IocArtifact`, `FlowTelemetryPayload`, `FlowAnomalyVerdict`, `AuditWorkloadSize`, `AuditProgressState`, `HikariPortRule`, `GovernanceCadenceItem`, `HikariPolicy`.
- **Persistence Port (`TelemetryStore.kt`)**: Pure domain records (`SimulationRunRecord`, `GovernanceControl`) and the `TelemetryStore` interface inverting dependencies between `:core:engine` and `:core:data`.
- **Cryptographic Signing Contract (`EvidenceSigner.kt`, `SakCryptoVault.kt`, `SakProvenance.kt`)**: `EvidenceSigner` interface, JVM `InMemoryHmacSigner`, key rotation & verification state machine (`SakCryptoVault`), and SHA-256/hex utilities.
- **Storage Safety Bounds (`EvidenceBoundsPolicy.kt`)**: Non-mutating UTF-8 byte caps, valid bounded IOC JSON encoding, retention telemetry, and single-line report escaping.

## Verification
```bash
./gradlew :core:model:test --no-scan
```
