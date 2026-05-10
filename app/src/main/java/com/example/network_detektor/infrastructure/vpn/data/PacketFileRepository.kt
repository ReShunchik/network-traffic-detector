package com.example.network_detektor.infrastructure.vpn.data

import android.content.Context
import android.util.Log
import com.example.network_detektor.infrastructure.vpn.data.PacketRepository
import com.example.network_detektor.infrastructure.vpn.data.models.StorageStats
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.io.File
import java.io.FileWriter
import java.io.BufferedWriter
import java.text.SimpleDateFormat
import java.util.*
import kotlin.math.min

class PacketFileRepository(context: Context) : PacketRepository {

    private val storageDir: File
    private val dateFormat = SimpleDateFormat("yyyy-MM-dd", Locale.US)
    private val timeFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    private var writer: BufferedWriter? = null
    private var writeCount = 0

    companion object {
        private const val TAG = "PacketFileRepo"
        private const val MAX_FILE_SIZE_MB = 10
        private const val MAX_FILES = 5
    }

    init {
        storageDir = File(context.filesDir, "packet_logs")
        if (!storageDir.exists()) {
            storageDir.mkdirs()
            Log.d(TAG, "Created storage dir: ${storageDir.absolutePath}")
        }
    }

    override fun savePacket(packet: ParsedPacket) {
        try {
            if (writer == null) {
                writer = BufferedWriter(FileWriter(getCurrentLogFile(), true))
            }

            writer!!.write(formatPacketEntry(packet))
            writer!!.newLine()
            writeCount++

            // Сбрасываем на диск каждые 100 пакетов, а не каждый раз
            if (writeCount % 100 == 0) {
                writer!!.flush()
            }

        } catch (e: Exception) {
            Log.e(TAG, "Error saving packet", e)
        }
    }

    private fun formatPacketEntry(packet: ParsedPacket): String {
        val timestamp = timeFormat.format(Date())

        val ports = if (packet.sourcePort != null && packet.destinationPort != null) {
            ":${packet.sourcePort} -> ${packet.destinationAddress}:${packet.destinationPort}"
        } else {
            " -> ${packet.destinationAddress}"
        }

        val flags = if (packet.protocolName == "TCP" && packet.tcpFlags != null) {
            " flags=${formatTcpFlags(packet.tcpFlags!!)}"
        } else ""

        val payloadPreview = if (packet.payloadLength > 0) {
            val previewSize = min(64, packet.rawPayload.size)
            val hex = packet.rawPayload.take(previewSize)
                .joinToString(" ") { byte -> "%02x".format(byte) }
            " | payload(${packet.payloadLength}b): $hex"
        } else ""

        return "$timestamp [${packet.protocolName}] ${packet.sourceAddress}$ports$flags " +
                "ttl=${packet.ttl} size=${packet.totalLength}$payloadPreview"
    }

    private fun formatTcpFlags(flags: Int): String {
        val sb = StringBuilder()
        if (flags and 0x01 != 0) sb.append("F")
        if (flags and 0x02 != 0) sb.append("S")
        if (flags and 0x04 != 0) sb.append("R")
        if (flags and 0x08 != 0) sb.append("P")
        if (flags and 0x10 != 0) sb.append("A")
        if (flags and 0x20 != 0) sb.append("U")
        return sb.toString().ifEmpty { "0x${flags.toString(16)}" }
    }

    private fun getCurrentLogFile(): File {
        val today = dateFormat.format(Date())
        return File(storageDir, "packets_$today.log")
    }

    override fun getStats(): StorageStats {
        val files = storageDir.listFiles { file ->
            file.name.endsWith(".log")
        } ?: emptyArray()

        val totalSize = files.sumOf { it.length() }
        var totalLines = 0L

        files.forEach { file ->
            file.useLines { lines ->
                totalLines += lines.count()
            }
        }

        return StorageStats(
            fileCount = files.size,
            totalSizeBytes = totalSize,
            totalPackets = totalLines,
            storagePath = storageDir.absolutePath
        )
    }

    override fun deleteAll() {
        val files = storageDir.listFiles() ?: return
        files.forEach { it.delete() }
        Log.d(TAG, "All log files deleted")
    }

    override fun close() {
        writer?.flush()
        writer?.close()
        writer = null
    }
}