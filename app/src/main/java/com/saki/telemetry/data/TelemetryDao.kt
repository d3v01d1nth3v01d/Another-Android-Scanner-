package com.saki.telemetry.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TelemetryDao {
    @Query("SELECT * FROM telemetry_verdicts ORDER BY evaluatedAtEpochMs DESC LIMIT 200")
    fun observeVerdicts(): Flow<List<VerdictEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertVerdict(verdict: VerdictEntity)

    @Query("DELETE FROM telemetry_verdicts")
    suspend fun clearVerdicts()

    @Query("SELECT * FROM simulation_runs ORDER BY completedAtEpochMs DESC LIMIT 30")
    fun observeSimulationRuns(): Flow<List<SimulationRunEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSimulationRun(run: SimulationRunEntity)

    @Query("SELECT * FROM governance_controls ORDER BY controlId ASC")
    fun observeGovernanceControls(): Flow<List<GovernanceControlEntity>>

    @Query("SELECT COUNT(*) FROM governance_controls")
    suspend fun countGovernanceControls(): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertGovernanceControls(controls: List<GovernanceControlEntity>)

    @Query(
        "UPDATE governance_controls SET isVerified = :verified, lastReviewedEpochMs = :reviewedAt WHERE controlId = :controlId"
    )
    suspend fun updateGovernanceControlVerification(
        controlId: String,
        verified: Boolean,
        reviewedAt: Long
    )
}
