package com.saki.telemetry.data

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

/**
 * Type-safe base Room DAO interface standardizing common persistence operations across
 * [TelemetryEntity] tables in the SAKI telemetry vault.
 *
 * Concrete `@Dao` sub-interfaces specialize [T] to a single Room entity and declare
 * entity-scoped `@Query` operations while inheriting uniform `suspend` CRUD primitives.
 */
interface BaseTelemetryDao<T : TelemetryEntity> {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: T): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(entities: List<T>): List<Long>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAllIgnore(entities: List<T>): List<Long>

    @Upsert
    suspend fun upsert(entity: T): Long

    @Upsert
    suspend fun upsertAll(entities: List<T>): List<Long>

    @Update
    suspend fun update(entity: T): Int

    @Delete
    suspend fun delete(entity: T): Int

    @Delete
    suspend fun deleteAll(entities: List<T>): Int
}

/**
 * Type-safe Room DAO for evaluated flow scan results stored as [VerdictEntity] rows.
 */
@Dao
interface VerdictDao : BaseTelemetryDao<VerdictEntity> {
    @Query("SELECT * FROM telemetry_verdicts ORDER BY evaluatedAtEpochMs DESC, id DESC LIMIT 200")
    fun observeVerdicts(): Flow<List<VerdictEntity>>

    @Query("SELECT * FROM telemetry_verdicts WHERE id = :id LIMIT 1")
    suspend fun findById(id: Long): VerdictEntity?

    @Query("SELECT COUNT(*) FROM telemetry_verdicts")
    suspend fun countVerdicts(): Int

    @Query("DELETE FROM telemetry_verdicts WHERE evaluatedAtEpochMs < :cutoffEpochMs")
    suspend fun pruneVerdictsOlderThan(cutoffEpochMs: Long): Int

    @Query(
        """
        DELETE FROM telemetry_verdicts
        WHERE id NOT IN (
            SELECT id FROM telemetry_verdicts
            ORDER BY evaluatedAtEpochMs DESC, id DESC
            LIMIT :maxRows
        )
        """
    )
    suspend fun pruneExcessVerdicts(maxRows: Int): Int

    @Query("DELETE FROM telemetry_verdicts")
    suspend fun clearVerdicts()
}

/**
 * Type-safe Room DAO for batch simulation audit runs stored as [SimulationRunEntity] rows.
 */
@Dao
interface SimulationRunDao : BaseTelemetryDao<SimulationRunEntity> {
    @Query("SELECT * FROM simulation_runs ORDER BY completedAtEpochMs DESC, id DESC LIMIT 30")
    fun observeSimulationRuns(): Flow<List<SimulationRunEntity>>

    @Query("SELECT * FROM simulation_runs WHERE id = :id LIMIT 1")
    suspend fun findById(id: Long): SimulationRunEntity?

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

    @Query("DELETE FROM simulation_runs")
    suspend fun clearSimulationRuns()
}

/**
 * Type-safe Room DAO for governance compliance controls stored as [GovernanceControlEntity] rows.
 */
@Dao
interface GovernanceControlDao : BaseTelemetryDao<GovernanceControlEntity> {
    @Query("SELECT * FROM governance_controls ORDER BY controlId ASC")
    fun observeGovernanceControls(): Flow<List<GovernanceControlEntity>>

    @Query("SELECT * FROM governance_controls WHERE controlId = :controlId LIMIT 1")
    suspend fun findByControlId(controlId: String): GovernanceControlEntity?

    @Query("SELECT COUNT(*) FROM governance_controls")
    suspend fun countGovernanceControls(): Int

    @Query(
        "UPDATE governance_controls SET isVerified = :verified, lastReviewedEpochMs = :reviewedAt WHERE controlId = :controlId"
    )
    suspend fun updateGovernanceControlVerification(
        controlId: String,
        verified: Boolean,
        reviewedAt: Long
    )
}
