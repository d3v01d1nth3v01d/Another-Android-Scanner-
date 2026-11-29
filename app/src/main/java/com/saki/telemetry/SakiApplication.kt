package com.saki.telemetry

import android.app.Application
import android.content.Context
import androidx.startup.AppInitializer
import androidx.work.Configuration
import androidx.work.WorkManager
import com.saki.telemetry.core.AndroidKeystoreHmacSigner
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.data.AppPreferencesRepository
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.TelemetryRepository
import com.saki.telemetry.data.sakiPreferencesDataStore
import com.saki.telemetry.engine.BatchSimulationRunner
import com.saki.telemetry.engine.CoreKernelOrchestrator
import com.saki.telemetry.engine.FlowDetector
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.SakBatchSimulationController
import com.saki.telemetry.engine.SakiWorkerFactory
import com.saki.telemetry.model.TelemetryStore
import com.saki.telemetry.startup.AppContainerInitializer

class AppContainer(
    appContext: Context,
    val database: SakiDatabase,
    val preferencesRepository: AppPreferencesRepository,
    val cryptoVault: SakCryptoVault
) {
    constructor(application: Application) : this(
        appContext = application.applicationContext,
        database = SakiDatabase.getInstance(application),
        preferencesRepository = AppPreferencesRepository(application.sakiPreferencesDataStore),
        cryptoVault = SakCryptoVault(AndroidKeystoreHmacSigner.createOrFallback(application))
    )

    val boundsPolicy = EvidenceBoundsPolicy()
    val iocExtractor = IocExtractorEngine()
    val detector: FlowDetector = HeuristicFlowDetector(cryptoVault)
    val repository: TelemetryStore = TelemetryRepository(
        verdictDao = database.verdictDao(),
        simulationRunDao = database.simulationRunDao(),
        governanceControlDao = database.governanceControlDao(),
        boundsPolicy = boundsPolicy
    )
    val orchestrator = CoreKernelOrchestrator(
        detector = detector,
        cryptoVault = cryptoVault,
        iocExtractor = iocExtractor,
        boundsPolicy = boundsPolicy,
        repository = repository
    )
    val batchSimulationRunner = BatchSimulationRunner(
        detector = detector,
        orchestrator = orchestrator,
        cryptoVault = cryptoVault,
        repository = repository
    )
    val workerFactory = SakiWorkerFactory(batchSimulationRunner)
    val batchSimulationController = SakBatchSimulationController(
        workManagerProvider = { WorkManager.getInstance(appContext) }
    )
}

class SakiApplication : Application(), Configuration.Provider {
    val container: AppContainer by lazy {
        AppInitializer.getInstance(this)
            .initializeComponent(AppContainerInitializer::class.java)
    }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(container.workerFactory)
            .build()
}
