package com.saki.telemetry.data

import com.saki.telemetry.core.SqlLexicalGuard
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.engine.RustAnomalyVerdict
import com.saki.telemetry.engine.ThreatTier
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class TelemetryRepository(
    private val dao: TelemetryDao,
    private val sqlGuard: SqlLexicalGuard
) {
    private val json = Json { ignoreUnknownKeys = true }

    val persistedVerdicts: Flow<List<RustAnomalyVerdict>> = dao.observeVerdicts().map { rows ->
        rows.map { entity ->
            val iocs = runCatching {
                json.decodeFromString<List<IocArtifact>>(entity.iocJson)
            }.getOrDefault(emptyList())
            val tier = runCatching {
                ThreatTier.valueOf(entity.threatTierName)
            }.getOrDefault(ThreatTier.BASELINE)

            RustAnomalyVerdict(
                flowId = entity.flowId,
                sourceIp = entity.sourceIp,
                destinationIp = entity.destinationIp,
                destinationPort = entity.destinationPort,
                protocol = entity.protocol,
                severityScore = entity.severityScore,
                shannonEntropy = entity.shannonEntropy,
                threatTier = tier,
                primaryVector = entity.primaryVector,
                explanation = entity.explanation,
                hikariPortBlocked = entity.hikariPortBlocked,
                shtfRedlined = entity.shtfRedlined,
                autoPatchTag = entity.autoPatchTag,
                iocArtifacts = iocs,
                evidenceDigest = entity.evidenceDigest,
                protocolVersion = entity.protocolVersion,
                evaluatedAtEpochMs = entity.evaluatedAtEpochMs
            )
        }
    }

    val simulationRuns: Flow<List<SimulationRunEntity>> = dao.observeSimulationRuns()

    val governanceControls: Flow<List<GovernanceControlEntity>> = dao.observeGovernanceControls()

    suspend fun persistVerdict(verdict: RustAnomalyVerdict) {
        val safeFlowId = sqlGuard.guardForPersistence(verdict.flowId).safeValue
        val safeVector = sqlGuard.guardForPersistence(verdict.primaryVector).safeValue
        val safeExplanation = sqlGuard.guardForPersistence(verdict.explanation).safeValue
        val safeIocJson = sqlGuard.guardForPersistence(
            json.encodeToString(verdict.iocArtifacts)
        ).safeValue

        dao.insertVerdict(
            VerdictEntity(
                flowId = safeFlowId,
                sourceIp = verdict.sourceIp,
                destinationIp = verdict.destinationIp,
                destinationPort = verdict.destinationPort,
                protocol = verdict.protocol,
                severityScore = verdict.severityScore,
                shannonEntropy = verdict.shannonEntropy,
                threatTierName = verdict.threatTier.name,
                primaryVector = safeVector,
                explanation = safeExplanation,
                hikariPortBlocked = verdict.hikariPortBlocked,
                shtfRedlined = verdict.shtfRedlined,
                autoPatchTag = verdict.autoPatchTag,
                iocJson = safeIocJson,
                evidenceDigest = verdict.evidenceDigest,
                protocolVersion = verdict.protocolVersion,
                evaluatedAtEpochMs = verdict.evaluatedAtEpochMs
            )
        )
    }

    suspend fun persistSimulationRun(run: SimulationRunEntity) {
        val safeRunId = sqlGuard.guardForPersistence(run.runId).safeValue
        dao.insertSimulationRun(run.copy(runId = safeRunId))
    }

    suspend fun clearPersistedVerdicts() {
        dao.clearVerdicts()
    }

    suspend fun toggleGovernanceControl(controlId: String, verified: Boolean) {
        dao.updateGovernanceControlVerification(
            controlId = controlId,
            verified = verified,
            reviewedAt = System.currentTimeMillis()
        )
    }

    suspend fun ensureDefaultGovernanceControls() {
        if (dao.countGovernanceControls() > 0) return
        val now = System.currentTimeMillis()
        val controls = listOf(
            GovernanceControlEntity(
                controlId = "PSEC-01",
                domain = "Security & Compliance",
                frameworkRequirement = "Adversarial Robustness & Model Abuse Defense",
                frameworkRef = "PurpleSec v0.9 §3.1 & §10.5 • NIST AI RMF",
                sakiImplementation = "Deterministic Tier-1 checks for Nmap recon, SYN floods, Slowloris, DNS tunneling, and deserialization gadgets.",
                verificationArtifact = "SakBatchSimulationWorker (1K/10K/100K cycles)",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-02",
                domain = "Security & Compliance",
                frameworkRequirement = "Privacy Standards & Data Unlearning",
                frameworkRef = "PurpleSec v0.9 §3.2.2 & §3.2.5 • GDPR / HIPAA",
                sakiImplementation = "Local loopback TLS pinning (SakCryptoVault), 4096-byte lexical SQL guard, and local-only Room audit vault.",
                verificationArtifact = "Room Audit Vault & Provenance Seal Verification",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-03",
                domain = "Design & Capability",
                frameworkRequirement = "Transparency, Explainability & Human Oversight",
                frameworkRef = "PurpleSec v0.9 §2.2 & §5.2 • EU AI Act",
                sakiImplementation = "Real-time Jetpack Compose telemetry console (NetworkScreen) with NIST CSF 2.0 severity scoring and Shannon entropy metrics.",
                verificationArtifact = "CoreKernelOrchestrator StateFlow Telemetry Feed",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-04",
                domain = "Enforcement & Governance",
                frameworkRequirement = "Accountability, RACI Ownership & Incident Disclosure",
                frameworkRef = "PurpleSec v0.9 §6 & §3.3.4 • ISO 42001",
                sakiImplementation = "Automatic severity escalation (>=9.5 lockdown, >=7.0 64KB IOC extraction) and SHA-256 watermarked evidence reports.",
                verificationArtifact = "ReportWatermarker & Incident Journal Export",
                isVerified = false,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-05",
                domain = "Enforcement & Governance",
                frameworkRequirement = "Hardware Fault Containment & Automated Patching",
                frameworkRef = "NIST AI RMF MANAGE 4.1 • SAKI Step 4",
                sakiImplementation = "1% SHTF Redlined EMF NaN/Infinity glitch containment with immediate key rotation and 1.4.0-rust-autoupgrade patch synthesis.",
                verificationArtifact = "SHTF Redline Self-Audit Assertion Pass",
                isVerified = false,
                lastReviewedEpochMs = now
            )
        )
        dao.insertGovernanceControls(controls)
    }
}
