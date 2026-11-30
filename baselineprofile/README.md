# `:baselineprofile` — Baseline Profile Generator & Startup Macrobenchmarks

Android test module (`com.android.test`, `androidx.baselineprofile`) generating ART Baseline Profiles (`BaselineProfileGenerator.kt`) and measuring cold startup performance (`StartupBenchmarks.kt`) against `:app`.

## Usage
```bash
# Generate Baseline Profile on a connected device or managed virtual device
./gradlew :app:generateReleaseBaselineProfile --no-scan
```
