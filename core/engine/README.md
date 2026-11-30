# `:core:engine` — Pure-JVM Heuristic Detector, Orchestrator & Report Builder

Pure-JVM Kotlin library (`saki.jvm.library`) depending exclusively on `:core:model`. Compiles and runs deterministic test suites without Android SDK, Room, WorkManager, or Robolectric overhead.

## Responsibilities
- **Heuristic Detection (`FlowDetector.kt`, `HeuristicFlowDetector.kt`)**: Bounded untrusted-input validation, Shannon entropy calculation (64 KB cap), marker prefix matching (4 KB cap), Hikari restricted-port policy, and HMAC-SHA256 verdict signing.
- **IOC Enrichment (`IocExtractorEngine.kt`)**: 64 KB-capped indicator extraction with strict IPv4 octet validation.
- **Pipeline Orchestration (`CoreKernelOrchestrator.kt`)**: Coordinates detection, IOC extraction, alert-state escalation, and persistence through the `TelemetryStore` port.
- **Batch Simulation (`BatchSimulationRunner.kt`)**: Cooperative-cancellable 33/33/33/1 synthetic benchmark runner persisting `SimulationRunRecord` snapshots via `TelemetryStore`.
- **Signed Reporting (`EvidenceReportBuilder.kt`)**: Deterministic plain-text report builder with single-line escaping and HMAC-SHA256 signature footer.

## Verification
```bash
./gradlew :core:engine:test --no-scan
```
