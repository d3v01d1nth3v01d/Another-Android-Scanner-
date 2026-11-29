package com.saki.telemetry.engine

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow

/**
 * Single-mechanism WorkManager controller for durable batch simulation execution.
 *
 * All simulation execution runs exclusively inside [SakBatchSimulationWorker], eliminating
 * duplicate caller-owned coroutines. Progress, cancellation, and recovery after process or
 * configuration changes are observed directly from [WorkManager].
 */
class SakBatchSimulationController(
    private val workManagerProvider: () -> WorkManager
) {
    companion object {
        const val UNIQUE_WORK_NAME = "sak_internal_self_audit_simulation_work"
    }

    private val selectedWorkload = MutableStateFlow(AuditWorkloadSize.ONE_K)

    val progress: Flow<AuditProgressState> = flow {
        emitAll(
            combine(
                selectedWorkload,
                workManagerProvider().getWorkInfosForUniqueWorkFlow(UNIQUE_WORK_NAME)
            ) { workload, workInfos ->
                mapWorkInfoToProgress(workload, workInfos.firstOrNull())
            }
        )
    }

    fun selectWorkload(size: AuditWorkloadSize) {
        selectedWorkload.value = size
    }

    fun startSelfAuditCycle(
        workload: AuditWorkloadSize = selectedWorkload.value
    ) {
        selectedWorkload.value = workload
        val request = OneTimeWorkRequestBuilder<SakBatchSimulationWorker>()
            .setInputData(
                workDataOf(SakBatchSimulationWorker.KEY_WORKLOAD_COUNT to workload.count)
            )
            .build()

        workManagerProvider().enqueueUniqueWork(
            UNIQUE_WORK_NAME,
            ExistingWorkPolicy.REPLACE,
            request
        )
    }

    fun abortCycle() {
        workManagerProvider().cancelUniqueWork(UNIQUE_WORK_NAME)
    }

    internal fun mapWorkInfoToProgress(
        selected: AuditWorkloadSize,
        workInfo: WorkInfo?
    ): AuditProgressState {
        if (workInfo == null) {
            return AuditProgressState(
                isRunning = false,
                workStateLabel = "IDLE",
                selectedWorkload = selected
            )
        }

        val data = when (workInfo.state) {
            WorkInfo.State.SUCCEEDED -> workInfo.outputData
            WorkInfo.State.RUNNING -> workInfo.progress
            WorkInfo.State.ENQUEUED, WorkInfo.State.BLOCKED -> workInfo.progress
            WorkInfo.State.FAILED, WorkInfo.State.CANCELLED -> workInfo.outputData
        }

        val total = data.getInt(SakBatchSimulationWorker.KEY_TOTAL_COUNT, 0)
        val workloadFromData = AuditWorkloadSize.fromCount(total) ?: selected
        val isActive = workInfo.state == WorkInfo.State.ENQUEUED ||
            workInfo.state == WorkInfo.State.RUNNING ||
            workInfo.state == WorkInfo.State.BLOCKED

        return AuditProgressState(
            isRunning = isActive,
            workStateLabel = workInfo.state.name,
            selectedWorkload = if (isActive) workloadFromData else selected,
            processedCount = data.getInt(SakBatchSimulationWorker.KEY_PROCESSED_COUNT, 0),
            totalCount = total,
            baselineCount = data.getInt(SakBatchSimulationWorker.KEY_BASELINE_COUNT, 0),
            baselinePassed = data.getInt(SakBatchSimulationWorker.KEY_BASELINE_PASSED, 0),
            elevatedCount = data.getInt(SakBatchSimulationWorker.KEY_ELEVATED_COUNT, 0),
            elevatedPassed = data.getInt(SakBatchSimulationWorker.KEY_ELEVATED_PASSED, 0),
            criticalCount = data.getInt(SakBatchSimulationWorker.KEY_CRITICAL_COUNT, 0),
            criticalPassed = data.getInt(SakBatchSimulationWorker.KEY_CRITICAL_PASSED, 0),
            faultCount = data.getInt(SakBatchSimulationWorker.KEY_FAULT_COUNT, 0),
            faultPassed = data.getInt(SakBatchSimulationWorker.KEY_FAULT_PASSED, 0),
            flowsPerSecond = data.getLong(SakBatchSimulationWorker.KEY_FLOWS_PER_SEC, 0L),
            durationMs = data.getLong(SakBatchSimulationWorker.KEY_DURATION_MS, 0L),
            lastCompletedRunId = data.getString(SakBatchSimulationWorker.KEY_RUN_ID)
        )
    }
}

/**
 * WorkManager [CoroutineWorker] that executes the full deterministic 33/33/33/1 simulation
 * batch, publishes intermediate progress via [setProgress], and persists final results.
 */
class SakBatchSimulationWorker(
    appContext: Context,
    params: WorkerParameters,
    private val runner: BatchSimulationRunner
) : CoroutineWorker(appContext, params) {
    companion object {
        const val KEY_WORKLOAD_COUNT = "workload_count"
        const val KEY_PROCESSED_COUNT = "processed_count"
        const val KEY_TOTAL_COUNT = "total_count"
        const val KEY_BASELINE_COUNT = "baseline_count"
        const val KEY_BASELINE_PASSED = "baseline_passed"
        const val KEY_ELEVATED_COUNT = "elevated_count"
        const val KEY_ELEVATED_PASSED = "elevated_passed"
        const val KEY_CRITICAL_COUNT = "critical_count"
        const val KEY_CRITICAL_PASSED = "critical_passed"
        const val KEY_FAULT_COUNT = "fault_count"
        const val KEY_FAULT_PASSED = "fault_passed"
        const val KEY_FLOWS_PER_SEC = "flows_per_sec"
        const val KEY_DURATION_MS = "duration_ms"
        const val KEY_RUN_ID = "run_id"
        const val KEY_ERROR_REASON = "error_reason"

        internal fun AuditProgressState.toWorkData(): Data = workDataOf(
            KEY_PROCESSED_COUNT to processedCount,
            KEY_TOTAL_COUNT to totalCount,
            KEY_BASELINE_COUNT to baselineCount,
            KEY_BASELINE_PASSED to baselinePassed,
            KEY_ELEVATED_COUNT to elevatedCount,
            KEY_ELEVATED_PASSED to elevatedPassed,
            KEY_CRITICAL_COUNT to criticalCount,
            KEY_CRITICAL_PASSED to criticalPassed,
            KEY_FAULT_COUNT to faultCount,
            KEY_FAULT_PASSED to faultPassed,
            KEY_FLOWS_PER_SEC to flowsPerSecond,
            KEY_DURATION_MS to durationMs,
            KEY_RUN_ID to lastCompletedRunId
        )
    }

    override suspend fun doWork(): Result {
        val requestedCount = inputData.getInt(KEY_WORKLOAD_COUNT, -1)
        val workload = AuditWorkloadSize.fromCount(requestedCount)
            ?: return Result.failure(
                workDataOf(KEY_ERROR_REASON to "Invalid workload count: $requestedCount")
            )

        return try {
            val finalState = runner.runBatch(workload) { snapshot ->
                setProgress(snapshot.toWorkData())
            }
            Result.success(finalState.toWorkData())
        } catch (ce: CancellationException) {
            throw ce
        } catch (ex: Exception) {
            Result.failure(
                workDataOf(KEY_ERROR_REASON to (ex.message ?: ex::class.java.simpleName))
            )
        }
    }
}
