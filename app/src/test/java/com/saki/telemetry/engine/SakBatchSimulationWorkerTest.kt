package com.saki.telemetry.engine

import android.content.Context
import android.util.Log
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import androidx.work.workDataOf
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.TelemetryRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SakBatchSimulationWorkerTest {

    private lateinit var context: Context
    private lateinit var database: SakiDatabase
    private lateinit var repository: TelemetryRepository
    private lateinit var vault: SakCryptoVault
    private lateinit var runner: BatchSimulationRunner
    private lateinit var workerFactory: SakiWorkerFactory

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        database = Room.inMemoryDatabaseBuilder(context, SakiDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val boundsPolicy = EvidenceBoundsPolicy()
        repository = TelemetryRepository(database.telemetryDao(), boundsPolicy)
        vault = SakCryptoVault(InMemoryHmacSigner())
        val detector = HeuristicFlowDetector(vault)
        val orchestrator = CoreKernelOrchestrator(
            detector = detector,
            cryptoVault = vault,
            iocExtractor = IocExtractorEngine(),
            boundsPolicy = boundsPolicy,
            repository = repository
        )
        runner = BatchSimulationRunner(
            detector = detector,
            orchestrator = orchestrator,
            cryptoVault = vault,
            repository = repository
        )
        workerFactory = SakiWorkerFactory(runner)

        val config = Configuration.Builder()
            .setMinimumLoggingLevel(Log.DEBUG)
            .setExecutor(SynchronousExecutor())
            .setTaskExecutor(SynchronousExecutor())
            .setWorkerFactory(workerFactory)
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun workerExecutesRealBatchSimulationAndPersistsResults() = runBlocking {
        val worker = TestListenableWorkerBuilder<SakBatchSimulationWorker>(context)
            .setInputData(
                workDataOf(
                    SakBatchSimulationWorker.KEY_WORKLOAD_COUNT to AuditWorkloadSize.ONE_K.count
                )
            )
            .setWorkerFactory(workerFactory)
            .build()

        val result = worker.doWork()

        assertTrue("Expected Result.success, got $result", result is ListenableWorker.Result.Success)
        val output = (result as ListenableWorker.Result.Success).outputData
        assertEquals(1_000, output.getInt(SakBatchSimulationWorker.KEY_PROCESSED_COUNT, 0))
        assertEquals(1_000, output.getInt(SakBatchSimulationWorker.KEY_TOTAL_COUNT, 0))
        assertNotNull(output.getString(SakBatchSimulationWorker.KEY_RUN_ID))

        val runs = repository.simulationRuns.first()
        assertEquals(1, runs.size)
        assertTrue(runs.first().allAssertionsPassed)
        assertEquals(1_000, runs.first().totalFlows)

        // 4 representative bucket highlights persisted to Room
        assertEquals(4, database.telemetryDao().countVerdicts())
    }

    @Test
    fun workerRejectsInvalidWorkloadInput() = runBlocking {
        val worker = TestListenableWorkerBuilder<SakBatchSimulationWorker>(context)
            .setInputData(workDataOf(SakBatchSimulationWorker.KEY_WORKLOAD_COUNT to -42))
            .setWorkerFactory(workerFactory)
            .build()

        val result = worker.doWork()
        assertTrue("Expected Result.failure, got $result", result is ListenableWorker.Result.Failure)
        assertEquals(0, database.telemetryDao().countSimulationRuns())
    }

    @Test
    fun batchRunnerCancellation_abortsCleanlyWithoutPersistingCompletedRun() = runBlocking {
        var cancelled = false
        val job = launch {
            try {
                runner.runBatch(AuditWorkloadSize.HUNDRED_K) { snapshot ->
                    if (snapshot.processedCount > 0) {
                        this@launch.cancel("Simulated user abort")
                    }
                }
            } catch (_: CancellationException) {
                cancelled = true
            }
        }
        job.join()

        assertTrue("Expected cooperative CancellationException", cancelled)
        assertEquals(0, database.telemetryDao().countSimulationRuns())
    }

    @Test
    fun controllerEnqueuesAndCancelsUniqueWorkInWorkManager() {
        val workManager = WorkManager.getInstance(context)
        val controller = SakBatchSimulationController { workManager }

        controller.startSelfAuditCycle(AuditWorkloadSize.ONE_K)
        val infosAfterStart = workManager.getWorkInfosForUniqueWork(
            SakBatchSimulationController.UNIQUE_WORK_NAME
        ).get()
        assertTrue(infosAfterStart.isNotEmpty())

        controller.abortCycle()
        val infosAfterCancel = workManager.getWorkInfosForUniqueWork(
            SakBatchSimulationController.UNIQUE_WORK_NAME
        ).get()
        assertTrue(
            infosAfterCancel.all {
                it.state == WorkInfo.State.CANCELLED || it.state == WorkInfo.State.SUCCEEDED
            }
        )
    }
}
