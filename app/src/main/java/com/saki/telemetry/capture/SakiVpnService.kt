/*
 * Copyright 2026 SAKI Telemetry Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.saki.telemetry.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.saki.telemetry.R
import com.saki.telemetry.engine.FlowTelemetryPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import timber.log.Timber
import java.io.FileInputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Stage 1 local-only VpnService inspection tunnel.
 *
 * Establishes a local TUN loop for capturing and inspecting IPv4/IPv6 network traffic
 * without external network rerouting. Feeds L3/L4 telemetry into [LiveTelemetryStageCoordinator]
 * and the bounded flight-recorder [RingBufferPcapWriter].
 */
class SakiVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.saki.telemetry.capture.ACTION_START"
        const val ACTION_STOP = "com.saki.telemetry.capture.ACTION_STOP"
        private const val NOTIFICATION_CHANNEL_ID = "saki_telemetry_stage1_vpn"
        private const val NOTIFICATION_ID = 2026

        val isRunning = AtomicBoolean(false)
        @Volatile
        var telemetrySink: ((FlowTelemetryPayload, ByteArray) -> Unit)? = null
        @Volatile
        var forwarder: TunPacketForwarder? = null

        fun startService(context: Context) {
            val intent = Intent(context, SakiVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            val intent = Intent(context, SakiVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    fun interface TunPacketForwarder {
        fun onPacket(packet: ByteArray, length: Int)
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(Dispatchers.IO + Job())
    private var readJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        if (action == ACTION_STOP) {
            stopVpnTunnel()
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundNotification()
        startVpnTunnel()
        return START_STICKY
    }

    private fun startForegroundNotification() {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "SAKI Stage 1 Live Telemetry",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Monitors local packet flows and ambient telemetry"
            }
            notificationManager.createNotificationChannel(channel)
        }

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notification: Notification = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle("SAKI Stage 1 Active")
            .setContentText("Local TUN packet inspection and sensory flight recorder running")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun startVpnTunnel() {
        if (isRunning.getAndSet(true)) return

        try {
            val builder = Builder()
                .setSession("SakiTelemetryStage1")
                .setMtu(1500)
                .addAddress("10.10.0.2", 32)
                .addRoute("10.10.0.0", 24)
                .addDnsServer("10.10.0.1")
                .setBlocking(true)

            vpnInterface = builder.establish()
            if (vpnInterface == null) {
                Timber.e("SakiVpnService: Builder.establish() returned null")
                isRunning.set(false)
                stopSelf()
                return
            }

            readJob = serviceScope.launch {
                val pfd = vpnInterface ?: return@launch
                val inputStream = FileInputStream(pfd.fileDescriptor)
                val buffer = ByteArray(32768)

                Timber.i("SakiVpnService: TUN inspection loop started")
                while (isActive && isRunning.get()) {
                    val bytesRead = try {
                        inputStream.read(buffer)
                    } catch (e: Exception) {
                        break
                    }
                    if (bytesRead <= 0) continue

                    val packetData = buffer.copyOf(bytesRead)
                    forwarder?.onPacket(packetData, bytesRead)

                    val payload = parseIpPacket(packetData, bytesRead)
                    if (payload != null) {
                        telemetrySink?.invoke(payload, packetData)
                    }
                }
            }
        } catch (e: Exception) {
            Timber.e(e, "SakiVpnService: Exception establishing VPN interface")
            stopVpnTunnel()
            stopSelf()
        }
    }

    private fun parseIpPacket(data: ByteArray, length: Int): FlowTelemetryPayload? {
        if (length < 20) return null
        val version = (data[0].toInt() shr 4) and 0x0F
        if (version != 4 && version != 6) return null

        try {
            if (version == 4) {
                val headerLength = (data[0].toInt() and 0x0F) * 4
                if (length < headerLength) return null
                val protocolNum = data[9].toInt() and 0xFF
                val protocolStr = when (protocolNum) {
                    6 -> "TCP"
                    17 -> "UDP"
                    1 -> "ICMP"
                    else -> "OTHER"
                }
                val srcIp = InetAddress.getByAddress(data.copyOfRange(12, 16)).hostAddress ?: "0.0.0.0"
                val dstIp = InetAddress.getByAddress(data.copyOfRange(16, 20)).hostAddress ?: "0.0.0.0"

                var dstPort = 0
                var payloadOffset = headerLength
                var synBurst = 1

                if (protocolNum == 6 && length >= headerLength + 20) { // TCP
                    dstPort = ((data[headerLength + 2].toInt() and 0xFF) shl 8) or (data[headerLength + 3].toInt() and 0xFF)
                    val tcpDataOffset = ((data[headerLength + 12].toInt() shr 4) and 0x0F) * 4
                    val tcpFlags = data[headerLength + 13].toInt() and 0xFF
                    val isSyn = (tcpFlags and 0x02) != 0
                    if (isSyn) synBurst = 10
                    payloadOffset = headerLength + tcpDataOffset
                } else if (protocolNum == 17 && length >= headerLength + 8) { // UDP
                    dstPort = ((data[headerLength + 2].toInt() and 0xFF) shl 8) or (data[headerLength + 3].toInt() and 0xFF)
                    payloadOffset = headerLength + 8
                }

                val payloadBytes = if (payloadOffset < length) {
                    data.copyOfRange(payloadOffset, length)
                } else {
                    ByteArray(0)
                }

                return FlowTelemetryPayload(
                    flowId = "LIVE-V4-${System.currentTimeMillis()}-$dstPort",
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    destinationPort = dstPort,
                    protocol = protocolStr,
                    payloadBytes = payloadBytes,
                    synPacketsPerSec = synBurst,
                    distinctPortsTouched = 1,
                    openSockets = 1,
                    bytesPerSec = length,
                    wifiTofMeters = 6.5f,
                    emfSensorReading = 0.42f,
                    isSimulated = false,
                    timestampEpochMs = System.currentTimeMillis()
                )
            } else {
                // IPv6
                if (length < 40) return null
                val nextHeader = data[6].toInt() and 0xFF
                val protocolStr = when (nextHeader) {
                    6 -> "TCP"
                    17 -> "UDP"
                    58 -> "ICMP"
                    else -> "OTHER"
                }
                val srcIp = InetAddress.getByAddress(data.copyOfRange(8, 24)).hostAddress ?: "::"
                val dstIp = InetAddress.getByAddress(data.copyOfRange(24, 40)).hostAddress ?: "::"
                var dstPort = 0
                var payloadOffset = 40

                if (nextHeader == 6 && length >= 60) {
                    dstPort = ((data[42].toInt() and 0xFF) shl 8) or (data[43].toInt() and 0xFF)
                    payloadOffset = 60
                } else if (nextHeader == 17 && length >= 48) {
                    dstPort = ((data[42].toInt() and 0xFF) shl 8) or (data[43].toInt() and 0xFF)
                    payloadOffset = 48
                }

                val payloadBytes = if (payloadOffset < length) {
                    data.copyOfRange(payloadOffset, length)
                } else {
                    ByteArray(0)
                }

                return FlowTelemetryPayload(
                    flowId = "LIVE-V6-${System.currentTimeMillis()}-$dstPort",
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    destinationPort = dstPort,
                    protocol = protocolStr,
                    payloadBytes = payloadBytes,
                    synPacketsPerSec = 1,
                    distinctPortsTouched = 1,
                    openSockets = 1,
                    bytesPerSec = length,
                    wifiTofMeters = 6.5f,
                    emfSensorReading = 0.42f,
                    isSimulated = false,
                    timestampEpochMs = System.currentTimeMillis()
                )
            }
        } catch (e: Exception) {
            Timber.w(e, "SakiVpnService: Error parsing packet frame")
            return null
        }
    }

    private fun stopVpnTunnel() {
        isRunning.set(false)
        readJob?.cancel()
        readJob = null
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Timber.w(e, "SakiVpnService: Error closing vpnInterface")
        } finally {
            vpnInterface = null
        }
    }

    override fun onDestroy() {
        stopVpnTunnel()
        super.onDestroy()
    }
}
