package com.saki.telemetry.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        VerdictEntity::class,
        SimulationRunEntity::class,
        GovernanceControlEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class SakiDatabase : RoomDatabase() {
    abstract fun telemetryDao(): TelemetryDao

    companion object {
        @Volatile
        private var instance: SakiDatabase? = null

        fun getInstance(context: Context): SakiDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    SakiDatabase::class.java,
                    "saki_telemetry_vault.db"
                ).build().also { instance = it }
            }
        }
    }
}
