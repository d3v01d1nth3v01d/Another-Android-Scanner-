package com.saki.telemetry.data

import android.content.Context
import androidx.annotation.Keep
import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.engine.AuditWorkloadSize
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import java.io.IOException

/**
 * Dedicated Jetpack DataStore instance for application settings and user preferences.
 *
 * Stored in `datastore/saki_app_settings.preferences_pb`, completely isolated from
 * the primary Room telemetry database (`saki_telemetry_vault.db`). Uses a
 * [ReplaceFileCorruptionHandler] so corrupted preference files recover safely to defaults.
 */
val Context.sakiPreferencesDataStore: DataStore<Preferences> by preferencesDataStore(
    name = AppPreferencesRepository.DATASTORE_NAME,
    corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() }
)

@Keep
data class AppSettings(
    val watermarkEnabled: Boolean = true,
    val journalFilterName: String = DEFAULT_JOURNAL_FILTER,
    val defaultAuditWorkload: AuditWorkloadSize = AuditWorkloadSize.ONE_K,
    val persistSimulatedProbes: Boolean = true,
    val autoEnforceRetention: Boolean = true,
    val maxRetainedVerdicts: Int = EvidenceBoundsPolicy.DEFAULT_MAX_VERDICT_ROWS,
    val autoPcapOnAlert: Boolean = true
) {
    companion object {
        const val DEFAULT_JOURNAL_FILTER: String = "ALL"
    }
}

/**
 * Repository wrapping Jetpack Preferences [DataStore] to manage persistent application
 * settings and user preferences asynchronously and type-safely.
 */
class AppPreferencesRepository(
    private val dataStore: DataStore<Preferences>
) {
    companion object {
        const val DATASTORE_NAME: String = "saki_app_settings"
    }

    private object Keys {
        val WATERMARK_ENABLED = booleanPreferencesKey("watermark_enabled")
        val JOURNAL_FILTER_NAME = stringPreferencesKey("journal_filter_name")
        val DEFAULT_AUDIT_WORKLOAD = stringPreferencesKey("default_audit_workload")
        val PERSIST_SIMULATED_PROBES = booleanPreferencesKey("persist_simulated_probes")
        val AUTO_ENFORCE_RETENTION = booleanPreferencesKey("auto_enforce_retention")
        val MAX_RETAINED_VERDICTS = intPreferencesKey("max_retained_verdicts")
        val AUTO_PCAP_ON_ALERT = booleanPreferencesKey("auto_pcap_on_alert")
    }

    val settings: Flow<AppSettings> = dataStore.data
        .catch { exception ->
            if (exception is IOException) {
                emit(emptyPreferences())
            } else {
                throw exception
            }
        }
        .map { prefs ->
            val workload = prefs[Keys.DEFAULT_AUDIT_WORKLOAD]?.let { storedName ->
                AuditWorkloadSize.entries.firstOrNull { it.name == storedName }
            } ?: AuditWorkloadSize.ONE_K

            val rawMaxRows = prefs[Keys.MAX_RETAINED_VERDICTS]
                ?: EvidenceBoundsPolicy.DEFAULT_MAX_VERDICT_ROWS
            val boundedMaxRows = rawMaxRows.coerceIn(
                EvidenceBoundsPolicy.MIN_RETAINED_VERDICTS,
                EvidenceBoundsPolicy.MAX_RETAINED_VERDICTS
            )

            AppSettings(
                watermarkEnabled = prefs[Keys.WATERMARK_ENABLED] ?: true,
                journalFilterName = prefs[Keys.JOURNAL_FILTER_NAME]
                    ?: AppSettings.DEFAULT_JOURNAL_FILTER,
                defaultAuditWorkload = workload,
                persistSimulatedProbes = prefs[Keys.PERSIST_SIMULATED_PROBES] ?: true,
                autoEnforceRetention = prefs[Keys.AUTO_ENFORCE_RETENTION] ?: true,
                maxRetainedVerdicts = boundedMaxRows,
                autoPcapOnAlert = prefs[Keys.AUTO_PCAP_ON_ALERT] ?: true
            )
        }

    suspend fun setWatermarkEnabled(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[Keys.WATERMARK_ENABLED] = enabled
        }
    }

    suspend fun setJournalFilterName(filterName: String) {
        dataStore.edit { prefs ->
            prefs[Keys.JOURNAL_FILTER_NAME] = filterName
        }
    }

    suspend fun setDefaultAuditWorkload(workload: AuditWorkloadSize) {
        dataStore.edit { prefs ->
            prefs[Keys.DEFAULT_AUDIT_WORKLOAD] = workload.name
        }
    }

    suspend fun setPersistSimulatedProbes(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[Keys.PERSIST_SIMULATED_PROBES] = enabled
        }
    }

    suspend fun setAutoEnforceRetention(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[Keys.AUTO_ENFORCE_RETENTION] = enabled
        }
    }

    suspend fun setMaxRetainedVerdicts(maxRows: Int) {
        val clamped = maxRows.coerceIn(
            EvidenceBoundsPolicy.MIN_RETAINED_VERDICTS,
            EvidenceBoundsPolicy.MAX_RETAINED_VERDICTS
        )
        dataStore.edit { prefs ->
            prefs[Keys.MAX_RETAINED_VERDICTS] = clamped
        }
    }

    suspend fun setAutoPcapOnAlert(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[Keys.AUTO_PCAP_ON_ALERT] = enabled
        }
    }

    suspend fun resetToDefaults() {
        dataStore.edit { prefs ->
            prefs.clear()
        }
    }
}
