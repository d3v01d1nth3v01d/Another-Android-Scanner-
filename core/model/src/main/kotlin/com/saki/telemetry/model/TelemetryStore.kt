package com.saki.telemetry.model

import androidx.annotation.Keep
import com.saki.telemetry.engine.FlowAnomalyVerdict
import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.Serializable

/**
 * Pure domain record representing a completed deterministic batch simulation run,
 * decoupled from Room database entity annotations.
 */
@Keep
@Serializable
data class SimulationRunRecord(
    val id: Long = 0L,
    val runId: String,
    val totalFlows: Int,
    val baselineCount: Int,
    val baselinePassed: Int,
    val elevatedCount: Int,
    val elevatedPassed: Int,
    val criticalCount: Int,
    val criticalPassed: Int,
    val faultCount: Int,
    val faultPassed: Int,
    val allAssertionsPassed: Boolean,
    val flowsPerSecond: Long,
    val durationMs: Long,
    val completedAtEpochMs: Long
)

/**
 * Pure domain record representing a local governance/compliance checklist item,
 * decoupled from Room database entity annotations.
 */
@Keep
@Serializable
data class GovernanceControl(
    val controlId: String,
    val domain: String,
    val frameworkRequirement: String,
    val frameworkRef: String,
    val sakiImplementation: String,
    val verificationArtifact: String,
    val isVerified: Boolean,
    val lastReviewedEpochMs: Long
)

/**
 * Persistence boundary (port) decoupling pure-JVM domain orchestration (`:core:engine`) and
 * presentation (`:app`) from Android Room implementation details (`:core:data`).
 */
interface TelemetryStore {
    val persistedVerdicts: Flow<List<FlowAnomalyVerdict>>
    val simulationRuns: Flow<List<SimulationRunRecord>>
    val governanceControls: Flow<List<GovernanceControl>>

    suspend fun persistVerdict(
        verdict: FlowAnomalyVerdict,
        nowEpochMs: Long = System.currentTimeMillis(),
        enforceRetentionNow: Boolean = true
    )

    suspend fun persistSimulationRun(run: SimulationRunRecord)

    suspend fun enforceRetention(nowEpochMs: Long = System.currentTimeMillis()): Int

    suspend fun clearPersistedVerdicts()

    suspend fun toggleGovernanceControl(controlId: String, verified: Boolean)

    suspend fun ensureDefaultGovernanceControls()
}
