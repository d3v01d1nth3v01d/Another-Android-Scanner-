package com.saki.telemetry

import android.app.Application
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SqlLexicalGuard
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.TelemetryRepository
import com.saki.telemetry.engine.CoreKernelOrchestrator
import com.saki.telemetry.engine.SakBatchSimulationController
import com.saki.telemetry.engine.SakRustBridge

class AppContainer(application: Application) {
    val sqlGuard = SqlLexicalGuard()
    val cryptoVault = SakCryptoVault()
    val iocExtractor = IocExtractorEngine()
    val rustBridge = SakRustBridge()
    val database = SakiDatabase.getInstance(application)
    val repository = TelemetryRepository(database.telemetryDao(), sqlGuard)
    val orchestrator = CoreKernelOrchestrator(
        rustBridge = rustBridge,
        cryptoVault = cryptoVault,
        iocExtractor = iocExtractor,
        sqlGuard = sqlGuard,
        repository = repository
    )
    val batchSimulationController = SakBatchSimulationController(
        rustBridge = rustBridge,
        orchestrator = orchestrator,
        cryptoVault = cryptoVault,
        repository = repository
    )
}

class SakiApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
