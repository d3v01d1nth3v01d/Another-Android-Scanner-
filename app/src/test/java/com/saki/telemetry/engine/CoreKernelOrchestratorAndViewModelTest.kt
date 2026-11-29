package com.saki.telemetry.engine

import android.content.Context
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.saki.telemetry.AppContainer
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SessionAuthState
import com.saki.telemetry.data.AppPreferencesRepository
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.TelemetryRepository
import com.saki.telemetry.ui.JournalFilter
import com.saki.telemetry.ui.ProbePreset
import com.saki.telemetry.ui.SakiViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CoreKernelOrchestratorAndViewModelTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var database: SakiDatabase
    private lateinit var vault: SakCryptoVault
    private lateinit var boundsPolicy: EvidenceBoundsPolicy
    private lateinit var repository: TelemetryRepository
    private lateinit var orchestrator: CoreKernelOrchestrator
    private lateinit var dataStoreScope: CoroutineScope
    private lateinit var preferencesRepository: AppPreferencesRepository

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        context = ApplicationProvider.getApplicationContext()
        database = Room.inMemoryDatabaseBuilder(context, SakiDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        vault = SakCryptoVault(InMemoryHmacSigner())
        boundsPolicy = EvidenceBoundsPolicy()
        repository = TelemetryRepository(database, boundsPolicy)
        val detector = HeuristicFlowDetector(vault)
        orchestrator = CoreKernelOrchestrator(
            detector = detector,
            cryptoVault = vault,
            iocExtractor = IocExtractorEngine(),
            boundsPolicy = boundsPolicy,
            repository = repository
        )
        dataStoreScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val dataStore = PreferenceDataStoreFactory.create(
            scope = dataStoreScope,
            produceFile = { File(tempFolder.root, "vm_prefs.preferences_pb") }
        )
        preferencesRepository = AppPreferencesRepository(dataStore)
    }

    @After
    fun tearDown() {
        dataStoreScope.cancel()
        database.close()
        Dispatchers.resetMain()
    }

    @Test
    fun orchestrator_escalatesVaultStateAcrossBaselineElevatedAndSensorFault() = runBlocking {
        // 1. Baseline stays nominal and respects persistToVault = false
        val baseline = orchestrator.evaluateAndOrchestrate(
            payload = FlowTelemetryPayload(
                flowId = "ORCH-BASE",
                sourceIp = "10.0.0.1",
                destinationIp = "10.0.0.2",
                destinationPort = 443,
                payloadBytes = "GET /ok HTTP/1.1".toByteArray()
            ),
            persistToVault = false
        )
        assertEquals(SessionAuthState.NOMINAL, orchestrator.vaultState.value.authState)
        assertEquals(0, database.telemetryDao().countVerdicts())
        assertTrue(orchestrator.verifyVerdictSignature(baseline))

        // 2. Elevated (>= 7.0) marks ELEVATED_WATCH, extracts IOCs, and persists
        val elevated = orchestrator.evaluateAndOrchestrate(
            payload = FlowTelemetryPayload(
                flowId = "ORCH-ELEV",
                sourceIp = "10.0.0.5",
                destinationIp = "10.0.0.9",
                destinationPort = 4444,
                distinctPortsTouched = 15,
                payloadBytes = "PROBE 198.51.100.77".toByteArray()
            ),
            persistToVault = true
        )
        assertEquals(SessionAuthState.ELEVATED_WATCH, orchestrator.vaultState.value.authState)
        assertTrue(elevated.iocArtifacts.isNotEmpty())
        assertEquals(1, database.telemetryDao().countVerdicts())

        // 3. Sensor fault rotates signing key & enters SIMULATED_LOCKDOWN while old verdicts still verify
        val genBeforeFault = orchestrator.vaultState.value.keyGeneration
        val fault = orchestrator.evaluateAndOrchestrate(
            payload = FlowTelemetryPayload(
                flowId = "ORCH-FAULT",
                sourceIp = "169.254.0.1",
                destinationIp = "127.0.0.1",
                destinationPort = 8081,
                emfSensorReading = Float.NaN,
                payloadBytes = "FAULT".toByteArray()
            ),
            persistToVault = true
        )
        assertEquals(SessionAuthState.SIMULATED_LOCKDOWN, orchestrator.vaultState.value.authState)
        assertEquals(genBeforeFault + 1, orchestrator.vaultState.value.keyGeneration)
        assertTrue(orchestrator.verifyVerdictSignature(baseline))
        assertTrue(orchestrator.verifyVerdictSignature(elevated))
        assertTrue(orchestrator.verifyVerdictSignature(fault))

        // 4. Recovery restores NOMINAL and rotates key again
        orchestrator.restoreNominalAfterLockdown()
        assertEquals(SessionAuthState.NOMINAL, orchestrator.vaultState.value.authState)
        assertEquals(genBeforeFault + 2, orchestrator.vaultState.value.keyGeneration)

        orchestrator.clearLiveFeed()
        assertTrue(orchestrator.liveAnomalyFeed.value.isEmpty())
    }

    @Test
    fun adversarialInputs_boundExecutionTimeAndHandleOverflowCountersSafely() = runBlocking {
        // Adversarial ReDoS-like repeated digits/dots + oversized payload + extreme integer/timestamp bounds
        val hostilePayload = ("999.999.999.999.".repeat(6_000) + "198.51.100.99").toByteArray()
        val startNs = System.nanoTime()
        val verdict = orchestrator.evaluateAndOrchestrate(
            payload = FlowTelemetryPayload(
                flowId = "ADV-REDOS-OVERFLOW",
                sourceIp = "10.0.0.1",
                destinationIp = "10.0.0.2",
                destinationPort = Int.MAX_VALUE,
                protocol = "TCP",
                payloadBytes = hostilePayload,
                synPacketsPerSec = Int.MAX_VALUE,
                distinctPortsTouched = Int.MAX_VALUE,
                openSockets = Int.MAX_VALUE,
                bytesPerSec = Int.MIN_VALUE,
                wifiTofMeters = Float.POSITIVE_INFINITY,
                emfSensorReading = Float.NEGATIVE_INFINITY,
                timestampEpochMs = Long.MAX_VALUE
            ),
            persistToVault = false
        )
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        assertEquals(ThreatTier.SENSOR_FAULT, verdict.threatTier)
        assertEquals(65_535, verdict.destinationPort)
        assertTrue("Expected bounded execution time (< 2000ms), got ${elapsedMs}ms", elapsedMs < 2_000L)
        assertTrue(verdict.validationWarnings.isNotEmpty())
    }

    @Test
    fun viewModel_updatesSettingsVaultAndJournalState() = runBlocking {
        val container = AppContainer(
            appContext = context,
            database = database,
            preferencesRepository = preferencesRepository,
            cryptoVault = vault
        )
        val viewModel = SakiViewModel(container)

        viewModel.setJournalFilter(JournalFilter.CRITICAL_PLUS)
        val afterFilter = withTimeout(2_000L) {
            preferencesRepository.settings.first { it.journalFilterName == JournalFilter.CRITICAL_PLUS.name }
        }
        assertEquals(JournalFilter.CRITICAL_PLUS.name, afterFilter.journalFilterName)

        viewModel.setPersistSimulatedProbes(false)
        val afterPersistToggle = withTimeout(2_000L) {
            preferencesRepository.settings.first { !it.persistSimulatedProbes }
        }
        assertFalse(afterPersistToggle.persistSimulatedProbes)

        viewModel.setMaxRetainedVerdicts(100)
        val afterCap = withTimeout(2_000L) {
            preferencesRepository.settings.first { it.maxRetainedVerdicts == 100 }
        }
        assertEquals(100, afterCap.maxRetainedVerdicts)

        val genBefore = viewModel.vaultState.value.keyGeneration
        viewModel.rotateVaultKeys()
        assertEquals(genBefore + 1, viewModel.vaultState.value.keyGeneration)

        viewModel.injectPresetProbe(ProbePreset.NORMAL_HTTPS)
        val feed = withTimeout(2_000L) {
            viewModel.liveAnomalyFeed.first { it.isNotEmpty() }
        }
        assertTrue(viewModel.verifyVerdictSignature(feed.first()))

        viewModel.resetAppSettings()
        val afterReset = withTimeout(2_000L) {
            preferencesRepository.settings.first {
                it.journalFilterName == "ALL" && it.persistSimulatedProbes
            }
        }
        assertTrue(afterReset.watermarkEnabled)
    }
}
