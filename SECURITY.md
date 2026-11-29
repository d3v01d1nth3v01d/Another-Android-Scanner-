# Security, Privacy & Intellectual Property Policy

## 1. Exclusive Authoring & Governance Mandate

**Another Android Scanner (`Saki Telemetry` / `com.saki.telemetry`)** is a **private, proprietary, closed-authoring project**.

- **Authorized Maintainer:** Only the repository owner (`@d3v01d1nth3v01d`) is authorized to administer this repository, approve architecture changes, or merge code.
- **Authorized Automated Tooling:** Only owner-supervised **project AI/API workflows** explicitly invoked by `@d3v01d1nth3v01d` may generate, refactor, or build project files and architecture.
- **No External Contributors or Unsolicited Automation:**
  - Unsolicited third-party pull requests, external collaborators, public forks, and third-party dependency-PR bots (e.g., external automated PR services) are **not permitted** and will be closed without review.
  - All repository paths—including build logic, Gradle configuration, security modules, CI workflows, and governance files—are protected by [`.github/CODEOWNERS`](.github/CODEOWNERS) requiring exclusive review by `@d3v01d1nth3v01d`.

---

## 2. Supported Versions

Only the latest commit on `main` is actively maintained and receives security updates.

| Version / Branch | Supported |
| --- | --- |
| `main` (`>= 1.5.0-sim`) | :white_check_mark: Active |
| Prior tags / historical commits | :x: Unsupported |

---

## 3. Private Vulnerability Reporting

Because this project is private and exclusively maintained by `@d3v01d1nth3v01d`:

1. **Do NOT** disclose suspected vulnerabilities, architectural details, build configurations, or source excerpts in public issues, third-party bug bounty portals, external forums, or public repositories.
2. Report security findings **privately** using GitHub **Private Security Advisories** on this repository (`Security -> Advisories -> Report a vulnerability`), or directly through an owner-verified private channel.
3. Include minimal reproduction steps, affected module/file paths, and impact assessment—**never** attach real credentials, device packet captures, personal data, or signing keys.
4. Target triage response: within **72 hours** for confirmed high/critical issues affecting cryptographic signing, build/supply-chain integrity, or data containment.

---

## 4. Intellectual Property (IP), Privacy & Anti-Leak Hardening

### 4.1 Zero-Secret & Zero-PII Repository Policy
The following artifacts are **strictly prohibited** from ever being committed, logged in CI, or packaged into release outputs:

- Signing material & keys: `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `*.pem`, `*.key`, `keystore.properties`, `signing.properties`
- Credentials & environment secrets: `.env`, `.env.*`, `secrets.properties`, `api-keys.properties`, `google-services.json`, service-account JSON keys, OAuth tokens, GitHub PATs
- Sensitive operational captures & personal data: `*.pcap`, `*.pcapng`, device `logcat` dumps, memory heap dumps (`*.hprof`), personal user identifiers, or local workstation paths (`local.properties`)

Enforcement layers:
- Defensive [`.gitignore`](.gitignore) rules blocking secret, capture, dump, and local metadata file patterns.
- Automated **Security & Leak Hygiene Gate** in [`.github/workflows/android-ci.yml`](.github/workflows/android-ci.yml) that verifies `SECURITY.md` / `.github/CODEOWNERS` presence, rejects forbidden tracked file extensions, and scans tracked files for high-confidence secret patterns on every build.

### 4.2 AI / API Boundary & Data-Leakage Controls
All project AI/API usage operated by `@d3v01d1nth3v01d` must enforce the following guardrails:

- **Zero Training / Retention Exposure:** Project source code, architecture plans, and private prompts must only be processed via authorized owner-controlled API endpoints configured without third-party public training opt-in.
- **Secret Scrubbing:** Credentials, tokens, keystores, and personal device telemetry must never be sent to AI/API prompts or stored in agent logs/transcripts committed to git.
- **Owner Final Gate:** Every AI/API-authored architectural, build, or security modification requires verification (unit tests, Android Lint, R8/release check) and explicit approval by `@d3v01d1nth3v01d` before publishing to `main`.

### 4.3 Application & Build Artifact Hardening
- **Minimal Permission Posture:** [`app/src/main/AndroidManifest.xml`](app/src/main/AndroidManifest.xml) declares **zero** network-capture, internet, or hardware-sensor permissions; all telemetry flows remain strictly local and simulated.
- **Artifact Metadata Stripping:** Release builds enforce R8 code minification and resource shrinking, disable VCS metadata embedding (`vcsInfo { include = false }`), disable encrypted dependency-block embedding (`dependenciesInfo { includeInApk = false; includeInBundle = false }`), and disable unused `BuildConfig` generation across modules to prevent leaking repository URLs, commit hashes, library inventories, or host paths.
- **Local Data Containment:** `android:allowBackup="false"` prevents cloud/ADB backup extraction of Room SQLite data (`saki_telemetry_vault.db`). Evidence integrity uses non-exportable `AndroidKeyStore` HMAC-SHA256 keys (`:core:security`), and `EvidenceBoundsPolicy` enforces deterministic byte caps and 500-row / 7-day retention pruning.
- **Zero External Build Telemetry:** Gradle builds in CI explicitly disable external Build Scan / Develocity telemetry uploads (`--no-scan`, `DEVELOCITY_INJECTION_ENABLED=false`, `GITHUB_DEPENDENCY_GRAPH_ENABLED=false`) so project structure, module names, and task graphs are never transmitted to third-party servers.

---

## 5. Supply-Chain & CI/CD Integrity Controls

1. **Gradle Wrapper Integrity:** [`gradle/wrapper/gradle-wrapper.properties`](gradle/wrapper/gradle-wrapper.properties) pins an explicit `distributionSha256Sum` with `validateDistributionUrl=true`, validated on every CI run via `gradle/actions/wrapper-validation`.
2. **Strict Repository Scoping:** [`settings.gradle.kts`](settings.gradle.kts) and [`build-logic/settings.gradle.kts`](build-logic/settings.gradle.kts) enforce `RepositoriesMode.FAIL_ON_PROJECT_REPOS` with explicit `includeGroupByRegex` content filtering so `google()` and `mavenCentral()` resolve strictly scoped groups—mitigating dependency confusion and repository metadata leakage.
3. **Least-Privilege GitHub Actions:**
   - Top-level `permissions: {}` denies all default token scopes; jobs request only explicit `contents: read`.
   - `actions/checkout` enforces `persist-credentials: false` so GitHub tokens are never persisted inside `.git/config` while Gradle plugins or build scripts execute.
   - Workflows refuse execution on untrusted forks and never use `pull_request_target`.
4. **Pure-JVM Domain Isolation:** Cryptographic vault, bounds policy, IOC extraction, heuristic detection, and report formatting live in pure-JVM modules (`:core:model`, `:core:engine`) isolated from Android platform APIs and KSP/Room codegen (`:core:data`), shrinking the trusted computing base for every build step.
5. **Reproducible Non-Root Container Builds:** [`Dockerfile`](Dockerfile) runs under an unprivileged `builder` user (`uid 10001`) with canonical `$PATH` / `JAVA_HOME` / `ANDROID_HOME` configuration and zero-telemetry Gradle defaults, while [`.dockerignore`](.dockerignore) strips `.git/`, secrets, keystores, packet captures, and local caches from the Docker build context.

---

## 6. Recommended GitHub Repository & Ruleset Configuration

Repository-level GitHub web settings cannot be enforced by git files alone. `@d3v01d1nth3v01d` should maintain the following settings in GitHub Repository Settings:

- **General -> Visibility & Features:** Keep repository **Private**; disable **Forking**, **Wikis**, **Discussions**, and **Template repository**.
- **Rules -> Rulesets (`main` branch):**
  - Target `main` branch with **Restrict creations**, **Restrict deletions**, **Block force pushes**, and **Require a pull request before merging** (bypass allowed exclusively for `@d3v01d1nth3v01d` or authorized project automation).
  - Enable **Require review from Code Owners** (backed by `.github/CODEOWNERS`).
  - Enable **Require status checks to pass** (`Security & Leak Hygiene`, `Build, Lint & Unit Tests`).
  - Enable **Require signed commits** (GPG/SSH).
- **Code Security & Analysis:** Enable **Private vulnerability reporting**, **Secret scanning**, and **Push protection**; keep third-party external PR bots disabled.
- **Actions -> General:** Set default `GITHUB_TOKEN` workflow permissions to **Read repository contents and packages permissions** and disable **Allow GitHub Actions to create and approve pull requests**.
