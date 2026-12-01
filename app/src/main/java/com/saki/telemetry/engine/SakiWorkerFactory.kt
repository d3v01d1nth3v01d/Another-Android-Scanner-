package com.saki.telemetry.engine

import android.content.Context
import androidx.work.ListenableWorker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters

/**
 * Explicit [WorkerFactory] wiring [BatchSimulationRunner] into [SakBatchSimulationWorker].
 */
class SakiWorkerFactory(
    private val batchSimulationRunner: BatchSimulationRunner
) : WorkerFactory() {
    override fun createWorker(
        appContext: Context,
        workerClassName: String,
        workerParameters: WorkerParameters
    ): ListenableWorker? {
        return when (workerClassName) {
            SakBatchSimulationWorker::class.java.name -> SakBatchSimulationWorker(
                appContext = appContext,
                params = workerParameters,
                runner = batchSimulationRunner
            )

            else -> null
        }
    }
}
