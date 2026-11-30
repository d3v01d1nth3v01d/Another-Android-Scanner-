package com.saki.telemetry.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import com.saki.telemetry.core.SakProvenance

/**
 * Local Room database for persisted simulated telemetry verdicts, batch simulation runs,
 * and governance checklist items.
 *
 * Schema snapshots are exported via the Room Gradle Plugin (`androidx.room`) into
 * `core/data/schemas/` so future version bumps can be verified with explicit Room
 * `Migration` definitions and migration tests.
 */
@Database(
    entities = [
        VerdictEntity::class,
        SimulationRunEntity::class,
        GovernanceControlEntity::class
    ],
    version = SakProvenance.SCHEMA_VERSION,
    exportSchema = true
)
abstract class SakiDatabase : RoomDatabase() {
    abstract fun verdictDao(): VerdictDao
    abstract fun simulationRunDao(): SimulationRunDao
    abstract fun governanceControlDao(): GovernanceControlDao
    abstract fun telemetryDao(): TelemetryDao

    companion object {
        const val DATABASE_NAME: String = "saki_telemetry_vault.db"

        @Volatile
        private var instance: SakiDatabase? = null

        fun getInstance(context: Context): SakiDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    SakiDatabase::class.java,
                    DATABASE_NAME
                ).build().also { instance = it }
            }
        }
    }
}
