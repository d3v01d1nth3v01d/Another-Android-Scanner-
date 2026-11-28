package com.saki.telemetry

import android.app.Application
import androidx.work.Configuration
import androidx.work.WorkManager
import com.saki.telemetry.core.AndroidKeystoreHmacSigner
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.TelemetryRepository
import com.saki.telemetry.engine.BatchSimulationRunner
import com.saki.telemetry.engine.CoreKernelOrchestrator
import com.saki.telemetry.engine.FlowDetector
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.SakBatchSimulationController
import com.saki.telemetry.engine.SakiWorkerFactory

class AppContainer(application: Application) {
    val boundsPolicy = EvidenceBoundsPolicy()
    val evidenceSigner = AndroidKeystoreHmacSigner.createOrFallback(application)
    val cryptoVault = SakCryptoVault(evidenceSigner)
    val iocExtractor = IocExtractorEngine()
    val detector: FlowDetector = HeuristicFlowDetector(cryptoVault)
    val database = SakiDatabase.getInstance(application)
    val repository = TelemetryRepository(database.telemetryDao(), boundsPolicy)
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
        workManagerProvider = { WorkManager.getInstance(application) }
    )
}

class SakiApplication : Application(), Configuration.Provider {
    val container: AppContainer by lazy { AppContainer(this) }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(container.workerFactory)
            .build()
}
