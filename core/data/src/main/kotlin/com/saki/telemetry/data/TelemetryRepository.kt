package com.saki.telemetry.data

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.engine.FlowAnomalyVerdict
import com.saki.telemetry.engine.IocArtifact
import com.saki.telemetry.engine.ThreatTier
import com.saki.telemetry.model.GovernanceControl
import com.saki.telemetry.model.SimulationRunRecord
import com.saki.telemetry.model.TelemetryStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class TelemetryRepository(
    private val verdictDao: VerdictDao,
    private val simulationRunDao: SimulationRunDao,
    private val governanceControlDao: GovernanceControlDao,
    private val boundsPolicy: EvidenceBoundsPolicy
) : TelemetryStore {
    constructor(
        database: SakiDatabase,
        boundsPolicy: EvidenceBoundsPolicy
    ) : this(
        verdictDao = database.verdictDao(),
        simulationRunDao = database.simulationRunDao(),
        governanceControlDao = database.governanceControlDao(),
        boundsPolicy = boundsPolicy
    )

    private val json = Json { ignoreUnknownKeys = true }

    override val persistedVerdicts: Flow<List<FlowAnomalyVerdict>> = verdictDao.observeVerdicts().map { rows ->
        rows.map { entity ->
            val iocs = runCatching {
                json.decodeFromString<List<IocArtifact>>(entity.iocJson)
            }.getOrDefault(emptyList())
            val warnings = runCatching {
                json.decodeFromString<List<String>>(entity.validationWarningsJson)
            }.getOrDefault(emptyList())
            val tier = runCatching {
                ThreatTier.valueOf(entity.threatTierName)
            }.getOrDefault(ThreatTier.BASELINE)

            FlowAnomalyVerdict(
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
                sensorFaultDetected = entity.sensorFaultDetected,
                isSimulated = entity.isSimulated,
                validationWarnings = warnings,
                iocArtifacts = iocs,
                evidenceSignature = entity.evidenceSignature,
                signingKeyAlias = entity.signingKeyAlias,
                detectorEngineId = entity.detectorEngineId,
                evaluatedAtEpochMs = entity.evaluatedAtEpochMs
            )
        }
    }

    override val simulationRuns: Flow<List<SimulationRunRecord>> = simulationRunDao.observeSimulationRuns().map { rows ->
        rows.map(SimulationRunEntity::toDomain)
    }

    override val governanceControls: Flow<List<GovernanceControl>> = governanceControlDao.observeGovernanceControls().map { rows ->
        rows.map(GovernanceControlEntity::toDomain)
    }

    override suspend fun persistVerdict(
        verdict: FlowAnomalyVerdict,
        nowEpochMs: Long,
        enforceRetentionNow: Boolean
    ) {
        val boundedFlowId = boundsPolicy.boundTextForStorage(verdict.flowId).value
        val boundedVector = boundsPolicy.boundTextForStorage(verdict.primaryVector).value
        val boundedExplanation = boundsPolicy.boundTextForStorage(verdict.explanation).value
        val boundedIocJson = boundsPolicy.encodeBoundedIocJson(verdict.iocArtifacts)
        val boundedWarningsJson = json.encodeToString(
            verdict.validationWarnings.take(16).map { it.take(256) }
        )

        verdictDao.insert(
            VerdictEntity(
                flowId = boundedFlowId,
                sourceIp = verdict.sourceIp.take(64),
                destinationIp = verdict.destinationIp.take(64),
                destinationPort = verdict.destinationPort,
                protocol = verdict.protocol.take(16),
                severityScore = verdict.severityScore,
                shannonEntropy = verdict.shannonEntropy,
                threatTierName = verdict.threatTier.name,
                primaryVector = boundedVector,
                explanation = boundedExplanation,
                hikariPortBlocked = verdict.hikariPortBlocked,
                sensorFaultDetected = verdict.sensorFaultDetected,
                isSimulated = verdict.isSimulated,
                validationWarningsJson = boundedWarningsJson,
                iocJson = boundedIocJson,
                evidenceSignature = verdict.evidenceSignature,
                signingKeyAlias = verdict.signingKeyAlias,
                detectorEngineId = verdict.detectorEngineId,
                evaluatedAtEpochMs = verdict.evaluatedAtEpochMs
            )
        )
        if (enforceRetentionNow) {
            enforceRetention(nowEpochMs)
        }
    }

    override suspend fun persistSimulationRun(run: SimulationRunRecord) {
        val boundedRunId = boundsPolicy.boundTextForStorage(run.runId).value
        simulationRunDao.insert(run.copy(runId = boundedRunId).toEntity())
        val prunedRuns = simulationRunDao.pruneExcessSimulationRuns(boundsPolicy.maxRetainedSimulationRuns)
        boundsPolicy.recordRowsPruned(prunedRuns)
    }

    override suspend fun enforceRetention(nowEpochMs: Long): Int {
        val cutoff = nowEpochMs - boundsPolicy.retentionMaxAgeMs
        val prunedExpired = verdictDao.pruneVerdictsOlderThan(cutoff)
        val prunedExcess = verdictDao.pruneExcessVerdicts(boundsPolicy.maxRetainedVerdicts)
        val totalPruned = prunedExpired + prunedExcess
        boundsPolicy.recordRowsPruned(totalPruned)
        return totalPruned
    }

    override suspend fun clearPersistedVerdicts() {
        verdictDao.clearVerdicts()
    }

    override suspend fun toggleGovernanceControl(controlId: String, verified: Boolean) {
        governanceControlDao.updateGovernanceControlVerification(
            controlId = controlId,
            verified = verified,
            reviewedAt = System.currentTimeMillis()
        )
    }

    override suspend fun ensureDefaultGovernanceControls() {
        if (governanceControlDao.countGovernanceControls() > 0) return
        val now = System.currentTimeMillis()
        val controls = listOf(
            GovernanceControlEntity(
                controlId = "PSEC-01",
                domain = "Detection & Testing",
                frameworkRequirement = "Deterministic Rule Verification & Input Validation",
                frameworkRef = "PurpleSec v0.9 §3.1 • NIST AI RMF MEASURE",
                sakiImplementation = "Pure Kotlin HeuristicFlowDetector validates and bounds untrusted flow inputs, tested against threshold, malformed, and false-positive unit suites.",
                verificationArtifact = "SakBatchSimulationWorker + HeuristicFlowDetectorTest",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-02",
                domain = "Data Handling & Retention",
                frameworkRequirement = "Safe Parameterized Persistence & Bounded Retention",
                frameworkRef = "PurpleSec v0.9 §3.2.2 • Local Storage Hygiene",
                sakiImplementation = "Room parameterized queries preserve raw evidence verbatim without lexical rewriting; EvidenceBoundsPolicy caps field sizes and prunes rows beyond 500 records / 7 days.",
                verificationArtifact = "SakiDatabase Schema Export + TelemetryPersistenceTest",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-03",
                domain = "Transparency & Scope",
                frameworkRequirement = "Clear Simulation Labeling & Honest Capability Claims",
                frameworkRef = "PurpleSec v0.9 §2.2 • EU AI Act Transparency",
                sakiImplementation = "UI, manifest, and exported reports explicitly identify all telemetry as locally simulated with zero network-capture or hardware-sensor permissions.",
                verificationArtifact = "AndroidManifest.xml + README Scope Disclosure",
                isVerified = true,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-04",
                domain = "Evidence Integrity",
                frameworkRequirement = "Platform-Backed Evidence Signing & Safe Export",
                frameworkRef = "NIST CSF DE.AE • Android Keystore HMAC-SHA256",
                sakiImplementation = "Verdicts and exported text reports are signed with non-exportable AndroidKeyStore HMAC-SHA256 keys (supporting rotation and verification) with single-line export escaping.",
                verificationArtifact = "AndroidKeystoreHmacSigner + SakCryptoVaultTest",
                isVerified = false,
                lastReviewedEpochMs = now
            ),
            GovernanceControlEntity(
                controlId = "PSEC-05",
                domain = "Background Reliability",
                frameworkRequirement = "Durable WorkManager Execution & Cancellation",
                frameworkRef = "Android Architecture • WorkManager Contract",
                sakiImplementation = "Batch 33/33/33/1 simulation executes exclusively inside SakBatchSimulationWorker with SakiWorkerFactory injection, observable WorkInfo progress, and clean cancellation.",
                verificationArtifact = "SakBatchSimulationWorkerTest",
                isVerified = false,
                lastReviewedEpochMs = now
            )
        )
        governanceControlDao.insertAllIgnore(controls)
    }
}
