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

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.DigestOutputStream
import java.security.MessageDigest

/**
 * Pure JVM in-memory bounded ring buffer and PCAP file generator.
 *
 * Packages raw IP frames (LINKTYPE_RAW / DLT_RAW 101) into standard PCAP format (v2.4)
 * with SHA-256 tamper-evident integrity digests. Evicts oldest packets in FIFO order
 * when capacity bounds are exceeded.
 */
class RingBufferPcapWriter(
    val maxPackets: Int = DEFAULT_MAX_PACKETS,
    val maxBytes: Int = DEFAULT_MAX_BYTES
) {
    companion object {
        const val DEFAULT_MAX_PACKETS = 256
        const val DEFAULT_MAX_BYTES = 1024 * 1024 // 1 MB ring cap
        const val PCAP_MAGIC_LITTLE_ENDIAN = 0xa1b2c3d4.toInt()
        const val PCAP_VERSION_MAJOR = 2
        const val PCAP_VERSION_MINOR = 4
        const val DLT_RAW = 101 // LINKTYPE_RAW
        const val DEFAULT_SNAPLEN = 65535
    }

    data class CapturedPacket(
        val timestampEpochMs: Long,
        val originalLength: Int,
        val packetData: ByteArray
    )

    data class PcapSliceResult(
        val packetCount: Int,
        val totalBytes: Long,
        val sha256Hex: String,
        val filePath: String? = null
    )

    private val lock = Any()
    private val buffer = ArrayDeque<CapturedPacket>()
    private var currentByteCount = 0

    val packetCount: Int
        get() = synchronized(lock) { buffer.size }

    val currentBytes: Int
        get() = synchronized(lock) { currentByteCount }

    fun appendPacket(rawIpPacket: ByteArray, timestampEpochMs: Long = System.currentTimeMillis()) {
        if (rawIpPacket.isEmpty()) return
        val clampedData = if (rawIpPacket.size > DEFAULT_SNAPLEN) {
            rawIpPacket.copyOf(DEFAULT_SNAPLEN)
        } else {
            rawIpPacket
        }
        val entry = CapturedPacket(
            timestampEpochMs = timestampEpochMs,
            originalLength = rawIpPacket.size,
            packetData = clampedData
        )

        synchronized(lock) {
            while (buffer.size >= maxPackets || (currentByteCount + clampedData.size > maxBytes && buffer.isNotEmpty())) {
                val evicted = buffer.removeFirst()
                currentByteCount -= evicted.packetData.size
            }
            buffer.addLast(entry)
            currentByteCount += clampedData.size
        }
    }

    fun clear() {
        synchronized(lock) {
            buffer.clear()
            currentByteCount = 0
        }
    }

    fun flushToPcapSlice(outputStream: OutputStream): PcapSliceResult {
        val snapshot: List<CapturedPacket>
        synchronized(lock) {
            snapshot = buffer.toList()
        }

        val digest = MessageDigest.getInstance("SHA-256")
        val digestStream = DigestOutputStream(outputStream, digest)

        // 1. Write 24-byte PCAP Global Header (Little Endian)
        val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(PCAP_MAGIC_LITTLE_ENDIAN)
            putShort(PCAP_VERSION_MAJOR.toShort())
            putShort(PCAP_VERSION_MINOR.toShort())
            putInt(0) // thiszone (GMT)
            putInt(0) // sigfigs
            putInt(DEFAULT_SNAPLEN) // snaplen
            putInt(DLT_RAW) // network: LINKTYPE_RAW
        }
        digestStream.write(globalHeader.array())
        var totalBytesWritten = 24L

        // 2. Write Packet Records
        val packetHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        for (packet in snapshot) {
            packetHeader.clear()
            val sec = (packet.timestampEpochMs / 1000L).toInt()
            val usec = ((packet.timestampEpochMs % 1000L) * 1000L).toInt()
            packetHeader.putInt(sec)
            packetHeader.putInt(usec)
            packetHeader.putInt(packet.packetData.size) // incl_len
            packetHeader.putInt(packet.originalLength)   // orig_len

            digestStream.write(packetHeader.array())
            digestStream.write(packet.packetData)
            totalBytesWritten += 16L + packet.packetData.size
        }
        digestStream.flush()

        val sha256Hex = digest.digest().joinToString("") { "%02x".format(it) }
        return PcapSliceResult(
            packetCount = snapshot.size,
            totalBytes = totalBytesWritten,
            sha256Hex = sha256Hex
        )
    }

    fun writeSliceToFile(destinationFile: File): PcapSliceResult {
        destinationFile.parentFile?.mkdirs()
        val tempFile = File(destinationFile.parentFile, "${destinationFile.name}.tmp")
        val result = FileOutputStream(tempFile).use { fos ->
            flushToPcapSlice(fos)
        }
        if (destinationFile.exists()) {
            destinationFile.delete()
        }
        if (!tempFile.renameTo(destinationFile)) {
            tempFile.copyTo(destinationFile, overwrite = true)
            tempFile.delete()
        }
        return result.copy(filePath = destinationFile.absolutePath)
    }
}
