# `:app` — Saki Telemetry Android Application & Compose UI

Thin Android application shell (`saki.android.application`, `saki.android.compose`, `kotlin-serialization`, `namespace = "com.saki.telemetry"`) acting as the composition root and Jetpack Compose UI layer.

## Responsibilities
- **Composition Root & Startup (`SakiApplication.kt`, `startup/SakiStartupInitializers.kt`, `MainActivity.kt`)**: Jetpack App Startup dependency graph (`AppContainerInitializer`) assembling DataStore, Room, and Keystore vault into `AppContainer`, plus lazy WorkManager `Configuration.Provider`.
- **UI & Navigation (`ui/`)**: `SakiViewModel`, `SakiAppShell`, `SettingsSheetContent`, `NetworkScreen`, `AuditScreen`, `ComplianceScreen`, `IncidentJournalScreen`, shared `TelemetryComponents`, and Material3 theme. Operates strictly on pure domain records from `:core:model` (zero direct Room entity imports or KSP overhead).
- **Reporting Shell (`reporting/ReportWatermarker.kt`)**: Delegates signed report generation to `:core:engine`'s `EvidenceReportBuilder`, adds Android share `Intent` dispatch and Compose demo watermark overlay.
- **Release Hardening**: R8 minification, resource shrinking, `vcsInfo.include = false`, `dependenciesInfo.includeInApk = false`, `allowBackup="false"`, and zero network-capture/hardware-sensor permissions.

## Verification
```bash
./gradlew :app:lintDebug :app:assembleDebug :app:assembleRelease --no-scan
```
