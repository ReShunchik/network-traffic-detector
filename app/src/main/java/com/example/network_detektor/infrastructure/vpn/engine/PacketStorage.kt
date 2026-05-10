package com.example.network_detektor.infrastructure.vpn.engine

import android.util.Log
import com.example.network_detektor.infrastructure.vpn.data.PacketRepository
import com.example.network_detektor.infrastructure.vpn.data.models.StorageStats
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.util.concurrent.atomic.AtomicLong

class PacketStorage(
    private val repository: PacketRepository
) {
    companion object {
        private const val TAG = "PacketStorage"
    }

    private var packetCount = AtomicLong(0)
    private val logInterval = 100

    fun savePacket(packet: ParsedPacket) {
        repository.savePacket(packet)
        val count = packetCount.incrementAndGet()

        if (count % logInterval == 0L) {
            Log.d(TAG, "Progress: $count packets saved")
        }
    }

    fun getStats(): StorageStats = repository.getStats()

    fun getPacketCount(): Long = packetCount.get()

    fun reset() {
        packetCount.set(0)
        repository.deleteAll()
    }

    fun stopPacket() {
        repository.close()
    }
}

