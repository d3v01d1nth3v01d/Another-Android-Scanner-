package com.saki.telemetry.shizuku

import android.content.Context
import android.os.Bundle
import android.os.Process
import androidx.annotation.Keep
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import kotlin.system.exitProcess

/**
 * Structured representation of a parsed `/proc/net/{tcp,tcp6,udp,udp6}` socket row.
 */
data class ProcNetSocketRow(
    val protocol: String,
    val localIp: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int,
    val stateCodeHex: String,
    val uid: Int
)

/**
 * Stateless, read-only Stage 2 Shizuku UID 2000 UserService running in `app_process`.
 *
 * Security invariants:
 * - Zero shell execution (`Runtime.exec` / `ProcessBuilder` are never called).
 * - Zero string path arguments accepted over AIDL; tables are selected strictly by integer
 *   bitmask mapped internally to hardcoded `/proc/net/{tcp,tcp6,udp,udp6}` paths.
 * - Strict payload size cap ([MAX_IPC_PAYLOAD_BYTES] = 128 KB) stays safely below Android's
 *   ~1 MB shared Binder transaction buffer and reports truncation explicitly.
 * - Keeps both default and `(Context)` constructors for compatibility with Shizuku v13+ and older servers.
 */
@Keep
class SakiShizukuUserService : ISakiShizukuCollector.Stub {

    @Suppress("unused")
    constructor() : super()

    @Suppress("unused", "UNUSED_PARAMETER")
    constructor(context: Context) : super()

    companion object {
        const val FLAG_TCP: Int = 1 shl 0
        const val FLAG_TCP6: Int = 1 shl 1
        const val FLAG_UDP: Int = 1 shl 2
        const val FLAG_UDP6: Int = 1 shl 3
        const val FLAG_ALL_TABLES: Int = FLAG_TCP or FLAG_TCP6 or FLAG_UDP or FLAG_UDP6

        const val KEY_UID: String = "uid"
        const val KEY_PID: String = "pid"
        const val KEY_READABLE_MASK: String = "readable_mask"
        const val KEY_ROWS: String = "rows"
        const val KEY_TRUNCATED: String = "truncated"
        const val KEY_COLLECTED_AT_MS: String = "collected_at_ms"

        const val MAX_ROWS_PER_TABLE_LIMIT: Int = 512
        const val MAX_IPC_PAYLOAD_BYTES: Int = 128 * 1024

        private val ALLOWLISTED_TABLES: List<Triple<Int, String, String>> = listOf(
            Triple(FLAG_TCP, "TCP", "/proc/net/tcp"),
            Triple(FLAG_TCP6, "TCP6", "/proc/net/tcp6"),
            Triple(FLAG_UDP, "UDP", "/proc/net/udp"),
            Triple(FLAG_UDP6, "UDP6", "/proc/net/udp6")
        )

        /**
         * Pure-JVM helper to parse `/proc/net/{tcp,tcp6,udp,udp6}` lines (tagged with protocol prefix)
         * into structured [ProcNetSocketRow] objects for testing and app-side enrichment.
         */
        fun parseTaggedSnapshotLines(lines: List<String>): List<ProcNetSocketRow> {
            val parsed = ArrayList<ProcNetSocketRow>(lines.size)
            for (line in lines) {
                val sep = line.indexOf('|')
                if (sep <= 0) continue
                val tableTag = line.substring(0, sep)
                val rawRow = line.substring(sep + 1)
                parseProcNetRow(tableTag, rawRow)?.let { parsed.add(it) }
            }
            return parsed
        }

        fun parseProcNetRow(tableTag: String, rawLine: String): ProcNetSocketRow? {
            val tokens = rawLine.trim().split(WHITESPACE_REGEX)
            // Standard /proc/net/{tcp,udp} columns: sl local_address rem_address st tx:rx tr:tm retrnsmt uid ...
            if (tokens.size < 8) return null
            val localParts = tokens[1].split(':')
            val remoteParts = tokens[2].split(':')
            if (localParts.size != 2 || remoteParts.size != 2) return null

            val isV6 = tableTag.endsWith("6")
            val localIp = decodeProcHexIp(localParts[0], isV6) ?: return null
            val localPort = localParts[1].toIntOrNull(16) ?: return null
            val remoteIp = decodeProcHexIp(remoteParts[0], isV6) ?: return null
            val remotePort = remoteParts[1].toIntOrNull(16) ?: return null
            val stateHex = tokens[3].uppercase()
            val uid = tokens[7].toIntOrNull() ?: -1
            val protocol = if (tableTag.startsWith("UDP")) "UDP" else "TCP"

            return ProcNetSocketRow(
                protocol = protocol,
                localIp = localIp,
                localPort = localPort,
                remoteIp = remoteIp,
                remotePort = remotePort,
                stateCodeHex = stateHex,
                uid = uid
            )
        }

        internal fun decodeProcHexIp(hexAddr: String, isIpv6: Boolean): String? {
            if (!isIpv6) {
                if (hexAddr.length != 8) return null
                val raw = hexAddr.toLongOrNull(16) ?: return null
                // Linux /proc/net/tcp encodes IPv4 in host byte order (little-endian on ARM64/x86_64)
                val b0 = (raw and 0xFFL).toInt()
                val b1 = ((raw ushr 8) and 0xFFL).toInt()
                val b2 = ((raw ushr 16) and 0xFFL).toInt()
                val b3 = ((raw ushr 24) and 0xFFL).toInt()
                return "$b0.$b1.$b2.$b3"
            }

            if (hexAddr.length != 32) return null
            val bytes = ByteArray(16)
            for (wordIdx in 0 until 4) {
                val wordHex = hexAddr.substring(wordIdx * 8, (wordIdx + 1) * 8)
                val word = wordHex.toLongOrNull(16) ?: return null
                // Each 32-bit word is stored little-endian in /proc/net/tcp6
                bytes[wordIdx * 4 + 0] = (word and 0xFFL).toByte()
                bytes[wordIdx * 4 + 1] = ((word ushr 8) and 0xFFL).toByte()
                bytes[wordIdx * 4 + 2] = ((word ushr 16) and 0xFFL).toByte()
                bytes[wordIdx * 4 + 3] = ((word ushr 24) and 0xFFL).toByte()
            }
            // Detect IPv4-mapped IPv6 (::ffff:a.b.c.d) for clean downstream display
            val isIpv4Mapped = (0 until 10).all { bytes[it].toInt() == 0 } &&
                (bytes[10].toInt() and 0xFF) == 0xFF &&
                (bytes[11].toInt() and 0xFF) == 0xFF
            if (isIpv4Mapped) {
                return "${bytes[12].toInt() and 0xFF}.${bytes[13].toInt() and 0xFF}." +
                    "${bytes[14].toInt() and 0xFF}.${bytes[15].toInt() and 0xFF}"
            }
            val hextets = Array(8) { idx ->
                val hi = bytes[idx * 2].toInt() and 0xFF
                val lo = bytes[idx * 2 + 1].toInt() and 0xFF
                ((hi shl 8) or lo).toString(16)
            }
            return hextets.joinToString(":")
        }

        private val WHITESPACE_REGEX = Regex("\\s+")
    }

    override fun getCapabilities(): Bundle {
        var readableMask = 0
        for ((flag, _, path) in ALLOWLISTED_TABLES) {
            if (canReadProcFile(path)) {
                readableMask = readableMask or flag
            }
        }
        return Bundle().apply {
            putInt(KEY_UID, Process.myUid())
            putInt(KEY_PID, Process.myPid())
            putInt(KEY_READABLE_MASK, readableMask)
        }
    }

    override fun readSocketSnapshot(tableMask: Int, maxRowsPerTable: Int): Bundle {
        val safeRowLimit = maxRowsPerTable.coerceIn(1, MAX_ROWS_PER_TABLE_LIMIT)
        val rows = ArrayList<String>(64)
        var usedBytes = 0
        var truncated = false
        var readableMask = 0

        for ((flag, tag, path) in ALLOWLISTED_TABLES) {
            if ((tableMask and flag) == 0) continue
            val file = File(path)
            if (!file.exists() || !file.canRead()) continue
            readableMask = readableMask or flag

            runCatching {
                FileInputStream(file).use { fis ->
                    BufferedReader(InputStreamReader(fis, Charsets.UTF_8)).use { reader ->
                        // Skip header line
                        reader.readLine() ?: return@use
                        var tableRows = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            val trimmed = line.trim()
                            if (trimmed.isEmpty()) continue
                            if (tableRows >= safeRowLimit) {
                                truncated = true
                                break
                            }
                            val entry = "$tag|$trimmed"
                            val entryBytes = entry.toByteArray(Charsets.UTF_8).size + 8
                            if (usedBytes + entryBytes > MAX_IPC_PAYLOAD_BYTES) {
                                truncated = true
                                break
                            }
                            rows.add(entry)
                            usedBytes += entryBytes
                            tableRows++
                        }
                    }
                }
            }
        }

        return Bundle().apply {
            putInt(KEY_UID, Process.myUid())
            putInt(KEY_PID, Process.myPid())
            putInt(KEY_READABLE_MASK, readableMask)
            putStringArrayList(KEY_ROWS, rows)
            putBoolean(KEY_TRUNCATED, truncated)
            putLong(KEY_COLLECTED_AT_MS, System.currentTimeMillis())
        }
    }

    override fun destroy() {
        exitProcess(0)
    }

    private fun canReadProcFile(path: String): Boolean {
        return runCatching {
            val file = File(path)
            if (!file.exists() || !file.canRead()) return false
            FileInputStream(file).use { fis ->
                fis.read() >= 0
            }
        }.getOrDefault(false)
    }
}
