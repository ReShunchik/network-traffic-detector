package com.example.network_detektor.infrastructure.vpn.analysis

import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket

data class FlowKey(
    val srcAddress: String,
    val srcPort: Int,
    val dstAddress: String,
    val dstPort: Int,
    val protocol: Int,
) {
    companion object {
        fun from(packet: ParsedPacket): FlowKey {
            val srcPort = packet.sourcePort ?: 0
            val dstPort = packet.destinationPort ?: 0
            return FlowKey(
                srcAddress = packet.sourceAddress,
                srcPort = srcPort,
                dstAddress = packet.destinationAddress,
                dstPort = dstPort,
                protocol = packet.protocol,
            )
        }
    }

    override fun toString(): String {
        val proto = when (protocol) { 6 -> "TCP"; 17 -> "UDP"; else -> "proto$protocol" }
        return "$proto $srcAddress:$srcPort → $dstAddress:$dstPort"
    }
}
