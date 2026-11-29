# `:core:security` — Android Keystore Evidence Signer

Focused Android library module (`saki.android.library`, `namespace = "com.saki.telemetry.security"`) isolating Android platform cryptographic APIs from pure-JVM domain logic.

## Responsibilities
- **`AndroidKeystoreHmacSigner.kt`**: Implements `EvidenceSigner` backed by non-exportable `AndroidKeyStore` HMAC-SHA256 keys (`saki_evidence_hmac_v1`, `v2`, …), supporting key rotation while retaining prior aliases for historical verification and transparently falling back to `InMemoryHmacSigner` on non-Keystore JVM test hosts.

## Verification
```bash
./gradlew :core:security:testDebugUnitTest --no-scan
```
