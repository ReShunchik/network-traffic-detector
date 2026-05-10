package com.example.network_detektor.infrastructure.vpn.parser

import android.util.Log
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PacketParser {

    fun parse(rawPacket: ByteArray): ParsedPacket? {
        if (rawPacket.size < 20) {
            Log.w(TAG, "Packet too short: ${rawPacket.size} bytes")
            return null
        }

        return try {
            val buffer = ByteBuffer.wrap(rawPacket).order(ByteOrder.BIG_ENDIAN)

            // ---- IP Header ----
            val firstByte = buffer.get(0).toInt() and 0xFF
            val version = (firstByte shr 4) and 0x0F

            if (version != 4) {
                return null
            }

            val ihl = firstByte and 0x0F
            val headerLength = ihl * 4

            if (rawPacket.size < headerLength) {
                Log.w(TAG, "Packet smaller than IP header: ${rawPacket.size} < $headerLength")
                return null
            }

            val totalLength = ((buffer.get(2).toInt() and 0xFF) shl 8) or
                    (buffer.get(3).toInt() and 0xFF)

            val ttl = buffer.get(8).toInt() and 0xFF
            val protocol = buffer.get(9).toInt() and 0xFF
            val protocolName = getProtocolName(protocol)

            // IP адреса
            val srcAddr = ByteArray(4)
            val dstAddr = ByteArray(4)
            buffer.position(12)
            buffer.get(srcAddr)
            buffer.get(dstAddr)

            val sourceAddress = srcAddr.joinToString(".") { (it.toInt() and 0xFF).toString() }
            val destinationAddress = dstAddr.joinToString(".") { (it.toInt() and 0xFF).toString() }

            // ---- Транспортный уровень (TCP/UDP) ----
            var sourcePort: Int? = null
            var destinationPort: Int? = null
            var tcpFlags: Int? = null
            var transportHeaderLength = 0
            var sequenceNumber = 0L
            var acknowledgmentNumber = 0L

            if (headerLength + 4 <= rawPacket.size) {
                buffer.position(headerLength)

                when (protocol) {
                    PROTOCOL_TCP -> {
                        if (rawPacket.size >= headerLength + 20) {
                            try {
                                sourcePort = ((buffer.get().toInt() and 0xFF) shl 8) or
                                        (buffer.get().toInt() and 0xFF)
                                destinationPort = ((buffer.get().toInt() and 0xFF) shl 8) or
                                        (buffer.get().toInt() and 0xFF)

                                sequenceNumber =
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 24) or
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 16) or
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 8) or
                                     (buffer.get().toInt() and 0xFF).toLong()
                                acknowledgmentNumber =
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 24) or
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 16) or
                                    ((buffer.get().toInt() and 0xFF).toLong() shl 8) or
                                     (buffer.get().toInt() and 0xFF).toLong()

                                val dataOffset = ((buffer.get().toInt() and 0xFF) shr 4) and 0x0F
                                tcpFlags = buffer.get().toInt() and 0xFF
                                transportHeaderLength = dataOffset * 4
                            } catch (e: Exception) {
                                Log.w(TAG, "Error parsing TCP header", e)
                            }
                        }
                    }

                    PROTOCOL_UDP -> {
                        if (rawPacket.size >= headerLength + 8) {
                            try {
                                sourcePort = ((buffer.get().toInt() and 0xFF) shl 8) or
                                        (buffer.get().toInt() and 0xFF)
                                destinationPort = ((buffer.get().toInt() and 0xFF) shl 8) or
                                        (buffer.get().toInt() and 0xFF)
                                transportHeaderLength = 8
                            } catch (e: Exception) {
                                Log.w(TAG, "Error parsing UDP header", e)
                            }
                        }
                    }
                }
            }

            // Вычисляем payload
            val totalHeaders = headerLength + transportHeaderLength
            val payloadLength = maxOf(0, totalLength - totalHeaders)
            val rawPayload = if (payloadLength > 0) {
                try {
                    rawPacket.copyOfRange(totalHeaders, totalHeaders + payloadLength)
                } catch (e: Exception) {
                    ByteArray(0)
                }
            } else {
                ByteArray(0)
            }

            ParsedPacket(
                ipVersion = version,
                sourceAddress = sourceAddress,
                destinationAddress = destinationAddress,
                protocol = protocol,
                protocolName = protocolName,
                totalLength = totalLength,
                headerLength = headerLength,
                ttl = ttl,
                sourcePort = sourcePort,
                destinationPort = destinationPort,
                tcpFlags = tcpFlags,
                payloadLength = payloadLength,
                rawPayload = rawPayload,
                tcpHeaderLength = if (protocol == PROTOCOL_TCP) transportHeaderLength else 20,
                sequenceNumber = sequenceNumber,
                acknowledgmentNumber = acknowledgmentNumber,
            )

        } catch (e: Exception) {
            Log.e(TAG, "Error parsing packet", e)
            null
        }
    }

    private fun getProtocolName(protocol: Int): String = when (protocol) {
        PROTOCOL_TCP -> "TCP"
        PROTOCOL_UDP -> "UDP"
        PROTOCOL_ICMP -> "ICMP"
        else -> "UNKNOWN($protocol)"
    }

    companion object {
        private const val TAG = "PacketParser"

        const val PROTOCOL_ICMP = 1
        const val PROTOCOL_TCP = 6
        const val PROTOCOL_UDP = 17
    }
}