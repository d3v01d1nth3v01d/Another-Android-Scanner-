package com.saki.telemetry.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "telemetry_verdicts")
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
    val hikariPortBlocked: Boolean,
    val shtfRedlined: Boolean,
    val autoPatchTag: String?,
    val iocJson: String,
    val evidenceDigest: String,
    val protocolVersion: Int,
    val evaluatedAtEpochMs: Long
)

@Entity(tableName = "simulation_runs")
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
    val shtfCount: Int,
    val shtfPassed: Int,
    val allAssertionsPassed: Boolean,
    val flowsPerSecond: Long,
    val durationMs: Long,
    val patchSynthesized: String?,
    val completedAtEpochMs: Long
)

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
)
