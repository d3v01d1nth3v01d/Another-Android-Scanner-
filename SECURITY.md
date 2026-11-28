
# Security Policy

## Supported Versions

**Another Android Scanner (SAKI Telemetry)** is currently in pre-1.0 active development on the `main` branch. Security fixes are applied directly to `main` until the first tagged release is published.

| Version / Branch | Supported | Notes |
| :--- | :---: | :--- |
| `main` (HEAD) | Yes | Active development; receives all security fixes |
| Tagged Releases (`v0.x` / `v1.x`) | Planned | Once published, only the latest minor release will receive security patches |
| Forks / Unofficial Builds | No | Verify source provenance before running |

---

## Reporting a Vulnerability

**Do not open public GitHub Issues or Pull Requests for security vulnerabilities** (public issue/PR creation is restricted on this repository).

Please report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the repository's **Security** tab → **Advisories** → **Report a vulnerability**.
2. Provide:
   * Affected component(s) or class(es) (e.g., `AndroidKeystoreHmacSigner`, `SakCryptoVault`, `IocExtractorEngine`, `EvidenceBoundsPolicy`, `SakiDatabase`, or CI workflow files).
   * Steps to reproduce, proof-of-concept input, or crash/log trace (scrubbed of personal or sensitive data).
   * Potential security impact and any suggested remediation.

<!-- Optional fallback: add a dedicated security contact email + PGP fingerprint here if desired. -->

### Disclosure & Response Targets

* **Initial acknowledgment:** Within **72 hours** of receipt.
* **Triage & severity assessment:** Within **7 calendar days**.
* **Remediation & coordinated disclosure:** Target **30 days** for Critical/High findings and **60 days** for Medium/Low findings, coordinated with the reporter prior to public advisory publication.

---

## Security Architecture & Threat Model

SAKI Telemetry (`com.saki.telemetry`) is designed as a **non-root** Android defensive telemetry and tamper-evident evidence tool.

### In Scope

* **Cryptographic Integrity & Key Management:** Flaws in `AndroidKeystoreHmacSigner`, `EvidenceSigner`, `SakCryptoVault`, key generation parameters, nonce/IV reuse, or signature verification bypasses.
* **Evidence Tampering & Provenance:** Bypasses of `SakProvenance` chain validation or `ReportWatermarker` integrity markers.
* **Input Parsing & Resource Exhaustion:** Regular expression denial of service (ReDoS), memory exhaustion, or bounds bypasses in `IocExtractorEngine`, `EvidenceBoundsPolicy`, or `HeuristicFlowDetector`.
* **Local Data Exposure:** Unintended leakage of stored telemetry (`SakiDatabase`), preferences (`AppPreferencesRepository`), logs, or exported artifacts to unauthorized apps or external storage.
* **Supply Chain & CI/CD:** Workflow injection, unpinned GitHub Actions, unsafe Dependabot settings, or compromised build scripts.

### Out of Scope

* Attacks requiring physical device compromise with an unlocked bootloader, root/Magisk/kernel-level instrumentation (e.g., Frida hooking an already rooted device), or hardware extraction of TEE keys.
* Findings solely reproducible under mocked Robolectric unit-test environments where Android Keystore hardware enforcement is absent.
* Social engineering, phishing, or third-party infrastructure outside this repository.

---

## Supply-Chain & CI Security Controls

Maintainers enforce the following repository controls:

* **Least-Privilege Workflows:** GitHub Actions workflows default to read-only `GITHUB_TOKEN` permissions and grant elevated scopes only at the job level where strictly required.
* **Immutable Action Pinning:** Third-party GitHub Actions are pinned to full 40-character commit SHAs rather than mutable branch or major-version tags.
* **No Insecure External Execution:** Dependabot is strictly prohibited from enabling `insecure-external-code-execution`.
* **Dependency Review & SBOM Visibility:** Pull requests are gated by `dependency-review-action`, and Gradle dependencies are tracked via `gradle/libs.versions.toml` and CI dependency submission.
