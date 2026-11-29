package com.saki.telemetry.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TelemetryDao : VerdictDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertVerdict(verdict: VerdictEntity): Long

    @Query("SELECT * FROM simulation_runs ORDER BY completedAtEpochMs DESC, id DESC LIMIT 30")
    fun observeSimulationRuns(): Flow<List<SimulationRunEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSimulationRun(run: SimulationRunEntity): Long

    @Query("SELECT COUNT(*) FROM simulation_runs")
    suspend fun countSimulationRuns(): Int

    @Query(
        """
        DELETE FROM simulation_runs
        WHERE id NOT IN (
            SELECT id FROM simulation_runs
            ORDER BY completedAtEpochMs DESC, id DESC
            LIMIT :maxRows
        )
        """
    )
    suspend fun pruneExcessSimulationRuns(maxRows: Int): Int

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
