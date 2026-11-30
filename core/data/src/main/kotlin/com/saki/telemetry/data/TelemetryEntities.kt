package com.saki.telemetry.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.saki.telemetry.model.GovernanceControl
import com.saki.telemetry.model.SimulationRunRecord

/**
 * Sealed marker interface implemented by all Room entities in the SAKI telemetry vault.
 * Restricts [BaseTelemetryDao] type parameters to verified telemetry entity types.
 */
sealed interface TelemetryEntity

@Entity(
    tableName = "telemetry_verdicts",
    indices = [Index(value = ["evaluatedAtEpochMs"])]
)
data class VerdictEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val flowId: String,
    val sourceIp: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val severityScore: Float,
    val shannonEntropy: Float,
    val threatTierName: String,
    val primaryVector: String,
    val explanation: String,
    @ColumnInfo(name = "hikariPortBlocked")
    val hikariRestrictedPortMatch: Boolean,
    val sensorFaultDetected: Boolean,
    val isSimulated: Boolean,
    val validationWarningsJson: String,
    val iocJson: String,
    val evidenceSignature: String,
    val signingKeyAlias: String,
    val detectorEngineId: String,
    val evaluatedAtEpochMs: Long
) : TelemetryEntity

@Entity(
    tableName = "simulation_runs",
    indices = [Index(value = ["completedAtEpochMs"])]
)
data class SimulationRunEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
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
) : TelemetryEntity

@Entity(tableName = "governance_controls")
data class GovernanceControlEntity(
    @PrimaryKey val controlId: String,
    val domain: String,
    val frameworkRequirement: String,
    val frameworkRef: String,
    val sakiImplementation: String,
    val verificationArtifact: String,
    val isVerified: Boolean,
    val lastReviewedEpochMs: Long
) : TelemetryEntity

internal fun SimulationRunEntity.toDomain(): SimulationRunRecord = SimulationRunRecord(
    id = id,
    runId = runId,
    totalFlows = totalFlows,
    baselineCount = baselineCount,
    baselinePassed = baselinePassed,
    elevatedCount = elevatedCount,
    elevatedPassed = elevatedPassed,
    criticalCount = criticalCount,
    criticalPassed = criticalPassed,
    faultCount = faultCount,
    faultPassed = faultPassed,
    allAssertionsPassed = allAssertionsPassed,
    flowsPerSecond = flowsPerSecond,
    durationMs = durationMs,
    completedAtEpochMs = completedAtEpochMs
)

internal fun SimulationRunRecord.toEntity(): SimulationRunEntity = SimulationRunEntity(
    id = id,
    runId = runId,
    totalFlows = totalFlows,
    baselineCount = baselineCount,
    baselinePassed = baselinePassed,
    elevatedCount = elevatedCount,
    elevatedPassed = elevatedPassed,
    criticalCount = criticalCount,
    criticalPassed = criticalPassed,
    faultCount = faultCount,
    faultPassed = faultPassed,
    allAssertionsPassed = allAssertionsPassed,
    flowsPerSecond = flowsPerSecond,
    durationMs = durationMs,
    completedAtEpochMs = completedAtEpochMs
)

internal fun GovernanceControlEntity.toDomain(): GovernanceControl = GovernanceControl(
    controlId = controlId,
    domain = domain,
    frameworkRequirement = frameworkRequirement,
    frameworkRef = frameworkRef,
    sakiImplementation = sakiImplementation,
    verificationArtifact = verificationArtifact,
    isVerified = isVerified,
    lastReviewedEpochMs = lastReviewedEpochMs
)
