package com.example.network_detektor.infrastructure.vpn.data

import com.example.network_detektor.infrastructure.vpn.data.models.StorageStats
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket

interface PacketRepository {
    fun savePacket(packet: ParsedPacket)
    fun close()
    fun getStats(): StorageStats
    fun deleteAll()
}