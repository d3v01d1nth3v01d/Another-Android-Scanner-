# `:core:work` — WorkManager Batch Execution Layer

Android library module (`saki.android.library`, `namespace = "com.saki.telemetry.work"`) encapsulating durable WorkManager background execution of `BatchSimulationRunner`.

## Responsibilities
- **`SakBatchSimulationController.kt`**: Unique-work WorkManager scheduler/cancellation controller and `SakBatchSimulationWorker` (`CoroutineWorker`) reporting real-time `WorkInfo` progress.
- **`SakiWorkerFactory.kt`**: Explicit dependency-injection `WorkerFactory` wiring `BatchSimulationRunner` into `SakBatchSimulationWorker`.
- **`consumer-rules.pro`**: Automatic R8 consumer keep rule for `SakBatchSimulationWorker`.

## Verification
```bash
./gradlew :core:work:testDebugUnitTest --no-scan
```
