# `:core:data` — Room Persistence & Retention Store

Android library module (`saki.android.library`, `saki.android.room`, `kotlin-serialization`, `namespace = "com.saki.telemetry.data"`) isolating Room SQLite persistence and KSP annotation processing so UI and pure-JVM engine edits never invalidate Room code generation.

## Responsibilities
- **`SakiDatabase.kt`**: Room database (`saki_telemetry_vault.db`, `exportSchema = true`) exporting relocatable schema snapshots to `core/data/schemas/` via the official `androidx.room` Gradle Plugin.
- **`BaseTelemetryDao.kt`, `TelemetryDao.kt` & `TelemetryEntities.kt`**: Sealed `TelemetryEntity` hierarchy, generic `BaseTelemetryDao<T>` CRUD contract, specialized `VerdictDao`/`SimulationRunDao`/`GovernanceControlDao`, parameterized SQL queries, retention pruning, and entity-to-domain mappers.
- **`TelemetryRepository.kt`**: Implements `:core:model`'s `TelemetryStore` interface, enforcing `EvidenceBoundsPolicy` caps and automatic retention pruning.
- **`AppPreferencesRepository.kt`**: Isolated Jetpack Preferences DataStore (`saki_app_settings.preferences_pb`) with corruption recovery for persistent UI and retention preferences.

## Verification
```bash
./gradlew :core:data:testDebugUnitTest --no-scan
```
