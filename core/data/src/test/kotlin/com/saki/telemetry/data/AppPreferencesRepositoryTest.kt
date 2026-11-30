package com.saki.telemetry.data

import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.stringPreferencesKey
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.engine.AuditWorkloadSize
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

@OptIn(ExperimentalCoroutinesApi::class)
class AppPreferencesRepositoryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun createRepository(
        scope: CoroutineScope,
        fileName: String
    ): Pair<AppPreferencesRepository, DataStore<Preferences>> {
        val dataStore = PreferenceDataStoreFactory.create(
            corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
            scope = scope,
            produceFile = { File(tempFolder.root, fileName) }
        )
        return AppPreferencesRepository(dataStore) to dataStore
    }

    @Test
    fun defaults_matchExpectedSafeSettings() = runTest(UnconfinedTestDispatcher()) {
        val (repo, _) = createRepository(backgroundScope, "defaults.preferences_pb")

        val settings = repo.settings.first()
        assertTrue(settings.watermarkEnabled)
        assertEquals(AppSettings.DEFAULT_JOURNAL_FILTER, settings.journalFilterName)
        assertEquals(AuditWorkloadSize.ONE_K, settings.defaultAuditWorkload)
        assertTrue(settings.persistSimulatedProbes)
        assertTrue(settings.autoEnforceRetention)
        assertEquals(EvidenceBoundsPolicy.DEFAULT_MAX_VERDICT_ROWS, settings.maxRetainedVerdicts)
        assertTrue(settings.autoPcapOnAlert)
    }

    @Test
    fun updates_persistAcrossReadsAndResetToDefaults() = runTest(UnconfinedTestDispatcher()) {
        val (repo, _) = createRepository(backgroundScope, "updates.preferences_pb")

        repo.setWatermarkEnabled(false)
        repo.setJournalFilterName("CRITICAL_PLUS")
        repo.setDefaultAuditWorkload(AuditWorkloadSize.TEN_K)
        repo.setPersistSimulatedProbes(false)
        repo.setAutoEnforceRetention(false)
        repo.setMaxRetainedVerdicts(1_000)
        repo.setAutoPcapOnAlert(false)

        val updated = repo.settings.first()
        assertFalse(updated.watermarkEnabled)
        assertEquals("CRITICAL_PLUS", updated.journalFilterName)
        assertEquals(AuditWorkloadSize.TEN_K, updated.defaultAuditWorkload)
        assertFalse(updated.persistSimulatedProbes)
        assertFalse(updated.autoEnforceRetention)
        assertEquals(1_000, updated.maxRetainedVerdicts)
        assertFalse(updated.autoPcapOnAlert)

        repo.resetToDefaults()
        val reset = repo.settings.first()
        assertEquals(AppSettings(), reset)
    }

    @Test
    fun maxRetainedVerdicts_isClampedWithinBounds() = runTest(UnconfinedTestDispatcher()) {
        val (repo, _) = createRepository(backgroundScope, "clamped.preferences_pb")

        repo.setMaxRetainedVerdicts(5)
        assertEquals(
            EvidenceBoundsPolicy.MIN_RETAINED_VERDICTS,
            repo.settings.first().maxRetainedVerdicts
        )

        repo.setMaxRetainedVerdicts(999_999)
        assertEquals(
            EvidenceBoundsPolicy.MAX_RETAINED_VERDICTS,
            repo.settings.first().maxRetainedVerdicts
        )
    }

    @Test
    fun invalidStoredWorkloadEnum_fallsBackSafelyToOneK() = runTest(UnconfinedTestDispatcher()) {
        val (repo, dataStore) = createRepository(backgroundScope, "corrupt_enum.preferences_pb")

        dataStore.edit { prefs ->
            prefs[stringPreferencesKey("default_audit_workload")] = "UNKNOWN_LEGACY_SIZE"
        }

        assertEquals(AuditWorkloadSize.ONE_K, repo.settings.first().defaultAuditWorkload)
    }

    @Test
    fun corruptedPreferencesFile_recoversSafelyToDefaults() = runTest(UnconfinedTestDispatcher()) {
        val corruptFile = File(tempFolder.root, "corrupt_file.preferences_pb")
        corruptFile.writeBytes(byteArrayOf(0x01, 0x7F, 0x00, 0xFF.toByte(), 0x42))

        val (repo, _) = createRepository(backgroundScope, corruptFile.name)
        assertEquals(AppSettings(), repo.settings.first())
    }
}
