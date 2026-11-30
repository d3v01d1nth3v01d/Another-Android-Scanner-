package com.saki.telemetry.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import com.saki.telemetry.BuildConfig
import com.saki.telemetry.engine.FlowTelemetryPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import rikka.shizuku.Shizuku
import timber.log.Timber
import java.util.concurrent.atomic.AtomicInteger

data class ShizukuBridgeCapabilities(
    val uid: Int = -1,
    val pid: Int = -1,
    val readableTableMask: Int = 0
)

data class ShizukuSnapshotResult(
    val payloads: List<FlowTelemetryPayload>,
    val totalSocketRows: Int,
    val truncated: Boolean,
    val readableTableMask: Int,
    val serviceUid: Int
)

/**
 * Lifecycle-safe client bridge for the Stage 2 Shizuku UID 2000 [SakiShizukuUserService].
 *
 * All polling and UID-to-package enrichment stay strictly inside `:app`: if the app stops or
 * Stage 2 is disabled, polling stops immediately and [unbind] tears down the remote service
 * with zero orphaned UID 2000 threads.
 */
class ShizukuTelemetryBridge(
    private val appContext: Context,
    private val onStateChanged: (bound: Boolean, detail: String) -> Unit
) {
    companion object {
        const val SHIZUKU_PERMISSION_REQUEST_CODE: Int = 9200
        const val DEFAULT_POLL_INTERVAL_MS: Long = 3_500L
        const val DEFAULT_MAX_ROWS_PER_TABLE: Int = 256
    }

    @Volatile
    private var collector: ISakiShizukuCollector? = null

    @Volatile
    private var capabilities: ShizukuBridgeCapabilities = ShizukuBridgeCapabilities()

    @Volatile
    private var isBindingRequested: Boolean = false

    private var pollingJob: Job? = null
    private val snapshotCounter = AtomicInteger(0)

    private val userServiceArgs: Shizuku.UserServiceArgs by lazy {
        Shizuku.UserServiceArgs(
            ComponentName(appContext, SakiShizukuUserService::class.java)
        )
            .daemon(false)
            .processNameSuffix("shizuku_collector")
            .debuggable(BuildConfig.DEBUG)
            .version(BuildConfig.VERSION_CODE)
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val bound = ISakiShizukuCollector.Stub.asInterface(service)
            collector = bound
            val capsBundle = runCatching { bound?.getCapabilities() }.getOrNull()
            capabilities = ShizukuBridgeCapabilities(
                uid = capsBundle?.getInt(SakiShizukuUserService.KEY_UID, -1) ?: -1,
                pid = capsBundle?.getInt(SakiShizukuUserService.KEY_PID, -1) ?: -1,
                readableTableMask = capsBundle?.getInt(SakiShizukuUserService.KEY_READABLE_MASK, 0) ?: 0
            )
            Timber.i(
                "Stage 2 Shizuku collector connected uid=%d pid=%d readableMask=0x%x",
                capabilities.uid,
                capabilities.pid,
                capabilities.readableTableMask
            )
            onStateChanged(
                true,
                "Stage 2 Shizuku bound (UID=${capabilities.uid}, readableTables=0x${capabilities.readableTableMask.toString(16)})"
            )
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            collector = null
            capabilities = ShizukuBridgeCapabilities()
            Timber.i("Stage 2 Shizuku collector disconnected")
            onStateChanged(false, "Stage 2 Shizuku disconnected")
        }
    }

    fun isShizukuBinderAlive(): Boolean = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    fun hasShizukuPermission(): Boolean {
        if (!isShizukuBinderAlive()) return false
        return runCatching {
            !Shizuku.isPreV11() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
    }

    fun requestPermission(): Boolean {
        if (!isShizukuBinderAlive()) return false
        return runCatching {
            if (!Shizuku.isPreV11() && Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                Shizuku.requestPermission(SHIZUKU_PERMISSION_REQUEST_CODE)
                true
            } else {
                false
            }
        }.getOrDefault(false)
    }

    fun isBound(): Boolean = collector != null

    fun currentCapabilities(): ShizukuBridgeCapabilities = capabilities

    fun bind(): Boolean {
        if (!hasShizukuPermission()) {
            onStateChanged(false, "Shizuku binder unavailable or permission not granted")
            return false
        }
        if (collector != null) return true
        return runCatching {
            isBindingRequested = true
            Shizuku.bindUserService(userServiceArgs, serviceConnection)
            true
        }.onFailure { err ->
            isBindingRequested = false
            Timber.w(err, "Failed to bind Stage 2 Shizuku UserService")
            onStateChanged(false, "Failed to bind Shizuku UserService: ${err.message ?: "error"}")
        }.getOrDefault(false)
    }

    fun unbind() {
        stopPolling()
        val active = collector
        collector = null
        capabilities = ShizukuBridgeCapabilities()
        runCatching { active?.destroy() }
        if (isBindingRequested) {
            isBindingRequested = false
            runCatching {
                Shizuku.unbindUserService(userServiceArgs, serviceConnection, true)
            }
        }
        onStateChanged(false, "Stage 2 Shizuku stopped")
    }

    /**
     * Pulls a bounded single-shot `/proc/net/{tcp,tcp6,udp,udp6}` socket snapshot and converts
     * active remote endpoints into live [FlowTelemetryPayload] items (`isSimulated = false`).
     */
    fun captureSnapshotOnce(
        tableMask: Int = SakiShizukuUserService.FLAG_ALL_TABLES,
        maxRowsPerTable: Int = DEFAULT_MAX_ROWS_PER_TABLE
    ): ShizukuSnapshotResult? {
        val service = collector ?: return null
        val bundle = runCatching {
            service.readSocketSnapshot(tableMask, maxRowsPerTable)
        }.onFailure { err ->
            Timber.w(err, "Stage 2 readSocketSnapshot IPC failed")
        }.getOrNull() ?: return null

        val rawLines = bundle.getStringArrayList(SakiShizukuUserService.KEY_ROWS).orEmpty()
        val truncated = bundle.getBoolean(SakiShizukuUserService.KEY_TRUNCATED, false)
        val readableMask = bundle.getInt(SakiShizukuUserService.KEY_READABLE_MASK, 0)
        val serviceUid = bundle.getInt(SakiShizukuUserService.KEY_UID, -1)
        val collectedAt = bundle.getLong(SakiShizukuUserService.KEY_COLLECTED_AT_MS, System.currentTimeMillis())

        val rows = SakiShizukuUserService.parseTaggedSnapshotLines(rawLines)
        val seq = snapshotCounter.incrementAndGet()
        val payloads = aggregateSocketRowsToPayloads(
            rows = rows,
            snapshotSeq = seq,
            collectedAtEpochMs = collectedAt
        )
        return ShizukuSnapshotResult(
            payloads = payloads,
            totalSocketRows = rows.size,
            truncated = truncated,
            readableTableMask = readableMask,
            serviceUid = serviceUid
        )
    }

    fun startPolling(
        scope: CoroutineScope,
        intervalMs: Long = DEFAULT_POLL_INTERVAL_MS,
        onSnapshot: suspend (ShizukuSnapshotResult) -> Unit
    ) {
        stopPolling()
        pollingJob = scope.launch {
            while (isActive) {
                if (collector != null) {
                    val result = captureSnapshotOnce()
                    if (result != null) {
                        onSnapshot(result)
                    }
                }
                delay(intervalMs)
            }
        }
    }

    fun stopPolling() {
        pollingJob?.cancel()
        pollingJob = null
    }

    private fun aggregateSocketRowsToPayloads(
        rows: List<ProcNetSocketRow>,
        snapshotSeq: Int,
        collectedAtEpochMs: Long
    ): List<FlowTelemetryPayload> {
        val activeRows = rows.filter { row ->
            row.remotePort > 0 &&
                row.remoteIp != "0.0.0.0" &&
                row.remoteIp != "0:0:0:0:0:0:0:0"
        }
        if (activeRows.isEmpty()) return emptyList()

        val groupedByRemote = activeRows.groupBy { it.remoteIp to it.protocol }
        return groupedByRemote.entries.take(24).mapIndexed { idx, (key, entries) ->
            val (remoteIp, protocol) = key
            val representative = entries.first()
            val distinctPorts = entries.map { it.remotePort }.toSet().size
            val uidLabel = resolveUidPackageLabel(representative.uid)
            val summaryPayload = "SHIZUKU_PROC_NET uid=${representative.uid} pkg=$uidLabel " +
                "sockets=${entries.size} distinctPorts=$distinctPorts state=${representative.stateCodeHex}"
            FlowTelemetryPayload(
                flowId = "SHZ-$snapshotSeq-$idx",
                sourceIp = representative.localIp,
                destinationIp = remoteIp,
                destinationPort = representative.remotePort,
                protocol = protocol,
                payloadBytes = summaryPayload.toByteArray(Charsets.UTF_8),
                synPacketsPerSec = entries.count { it.stateCodeHex == "02" || it.stateCodeHex == "03" },
                distinctPortsTouched = distinctPorts,
                openSockets = entries.size,
                bytesPerSec = entries.size * 512,
                isSimulated = false,
                timestampEpochMs = collectedAtEpochMs
            )
        }
    }

    private fun resolveUidPackageLabel(uid: Int): String {
        if (uid < 0) return "unknown"
        return runCatching {
            val pkgs = appContext.packageManager.getPackagesForUid(uid)
            pkgs?.firstOrNull() ?: "uid:$uid"
        }.getOrDefault("uid:$uid")
    }
}
