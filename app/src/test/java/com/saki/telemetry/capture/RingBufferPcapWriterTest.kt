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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

class RingBufferPcapWriterTest {

    @Test
    fun emptyPcapSlice_generatesValidGlobalHeaderAndDigest() {
        val writer = RingBufferPcapWriter()
        val baos = ByteArrayOutputStream()
        val result = writer.flushToPcapSlice(baos)

        assertEquals(0, result.packetCount)
        assertEquals(24L, result.totalBytes)

        val bytes = baos.toByteArray()
        assertEquals(24, bytes.size)

        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(RingBufferPcapWriter.PCAP_MAGIC_LITTLE_ENDIAN, buffer.getInt())
        assertEquals(2, buffer.getShort().toInt())
        assertEquals(4, buffer.getShort().toInt())
        assertEquals(0, buffer.getInt()) // thiszone
        assertEquals(0, buffer.getInt()) // sigfigs
        assertEquals(65535, buffer.getInt()) // snaplen
        assertEquals(101, buffer.getInt()) // DLT_RAW (LINKTYPE_RAW)

        val expectedSha = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        assertEquals(expectedSha, result.sha256Hex)
    }

    @Test
    fun appendedPackets_areFormattedWithHeadersAndSha256Matches() {
        val writer = RingBufferPcapWriter()
        val packet1 = byteArrayOf(0x45, 0x00, 0x00, 0x28, 0x01, 0x02, 0x03, 0x04)
        val packet2 = byteArrayOf(0x45, 0x00, 0x00, 0x30, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f)

        writer.appendPacket(packet1, timestampEpochMs = 1700000000123L)
        writer.appendPacket(packet2, timestampEpochMs = 1700000000456L)

        val baos = ByteArrayOutputStream()
        val result = writer.flushToPcapSlice(baos)

        assertEquals(2, result.packetCount)
        val expectedBytes = 24L + (16L + packet1.size) + (16L + packet2.size)
        assertEquals(expectedBytes, result.totalBytes)

        val bytes = baos.toByteArray()
        val expectedSha = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        assertEquals(expectedSha, result.sha256Hex)

        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(24) // Skip global header

        // Packet 1
        val sec1 = buffer.getInt()
        val usec1 = buffer.getInt()
        val inclLen1 = buffer.getInt()
        val origLen1 = buffer.getInt()
        assertEquals((1700000000123L / 1000L).toInt(), sec1)
        assertEquals(((1700000000123L % 1000L) * 1000L).toInt(), usec1)
        assertEquals(packet1.size, inclLen1)
        assertEquals(packet1.size, origLen1)
        val p1Data = ByteArray(inclLen1)
        buffer.get(p1Data)
        assertTrue(packet1.contentEquals(p1Data))
    }

    @Test
    fun ringBufferEviction_dropsOldestPacketsWhenCapacityExceeded() {
        val writer = RingBufferPcapWriter(maxPackets = 3, maxBytes = 1000)
        val p1 = byteArrayOf(0x01)
        val p2 = byteArrayOf(0x02)
        val p3 = byteArrayOf(0x03)
        val p4 = byteArrayOf(0x04)

        writer.appendPacket(p1)
        writer.appendPacket(p2)
        writer.appendPacket(p3)
        assertEquals(3, writer.packetCount)

        // Adding 4th packet evicts p1
        writer.appendPacket(p4)
        assertEquals(3, writer.packetCount)

        val baos = ByteArrayOutputStream()
        val result = writer.flushToPcapSlice(baos)
        assertEquals(3, result.packetCount)

        // Verify remaining packets are p2, p3, p4
        val bytes = baos.toByteArray()
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(24)

        // 1st in ring is now p2
        buffer.position(buffer.position() + 16)
        assertEquals(0x02.toByte(), buffer.get())

        // 2nd in ring is p3
        buffer.position(buffer.position() + 16)
        assertEquals(0x03.toByte(), buffer.get())

        // 3rd in ring is p4
        buffer.position(buffer.position() + 16)
        assertEquals(0x04.toByte(), buffer.get())
    }

    @Test
    fun writeSliceToFile_writesAtomically() {
        val writer = RingBufferPcapWriter()
        writer.appendPacket(byteArrayOf(0x45, 0x00, 0x00, 0x20))

        val tempDir = File(System.getProperty("java.io.tmpdir"), "saki_pcap_test_${System.nanoTime()}")
        tempDir.mkdirs()
        val pcapFile = File(tempDir, "test_slice.pcap")

        try {
            val result = writer.writeSliceToFile(pcapFile)
            assertTrue(pcapFile.exists())
            assertEquals(pcapFile.length(), result.totalBytes)
            assertEquals(1, result.packetCount)
        } finally {
            pcapFile.delete()
            tempDir.delete()
        }
    }
}
