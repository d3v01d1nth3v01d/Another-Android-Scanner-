# `:lint-checks` — Custom Android Lint Security Detectors

Pure-JVM Gradle library (`saki.jvm.library`) registering custom project-wide Android Lint security checks (`Lint-Registry-v2: com.saki.telemetry.lint.SakiIssueRegistry`) wired into `:app` via `lintChecks(projects.lintChecks)` and enforced as errors in [`config/lint/lint.xml`](../config/lint/lint.xml).

## Detectors
- **`SakiUnsafeLogCall` (`UnsafeLogCallDetector`)**: Flags raw `android.util.Log` / `println` calls that risk leaking telemetry or cryptographic state.
- **`SakiWeakCryptoAlgorithm` (`WeakCryptoAlgorithmDetector`)**: Disallows weak hashes/ciphers (`MD5`, `SHA-1`, `DES`, `ECB`, etc.).
- **`SakiRawSqlQuery` (`RawSqlQueryDetector`)**: Enforces compile-time parameterized Room `@Query` usage by blocking `rawQuery`, `execSQL`, and `SimpleSQLiteQuery`.
- **`SakiHardcodedSecret` (`HardcodedSecretDetector`)**: Rejects hardcoded credential/secret literals assigned to sensitive fields or variables.

## Verification
```bash
./gradlew :lint-checks:test :app:lintDebug --no-scan
```
