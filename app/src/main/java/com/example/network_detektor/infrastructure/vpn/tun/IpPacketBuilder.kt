package com.example.network_detektor.infrastructure.vpn.tun

import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.nio.ByteBuffer

object IpPacketBuilder {

    fun buildSynAck(orig: ParsedPacket, clientIsn: Long): ByteArray {
        val buf = ByteBuffer.allocate(40)

        val srcIp = parseIp(orig.destinationAddress)
        val dstIp = parseIp(orig.sourceAddress)

        buf.put(0x45.toByte()); buf.put(0x00)
        buf.putShort(40)
        buf.putShort(0x0000)
        buf.putShort(0x4000.toShort())
        buf.put(64); buf.put(6)
        buf.putShort(0x0000)
        buf.put(srcIp); buf.put(dstIp)

        buf.putShort(orig.destinationPort!!.toShort())
        buf.putShort(orig.sourcePort!!.toShort())
        buf.putInt(0)  // наш ISN = 0
        buf.putInt(((clientIsn + 1) and 0xFFFFFFFFL).toInt())
        buf.put(0x50.toByte()); buf.put(0x12.toByte())
        buf.putShort(65535.toShort())
        buf.putShort(0x0000); buf.putShort(0x0000)

        val packet = buf.array()
        writeChecksum(packet, 10, calculateChecksum(packet, 0, 20))
        writeChecksum(packet, 36, calculateTcpUdpChecksum(packet, srcIp, dstIp, 6, 20, 20))
        return packet
    }

    fun buildAck(orig: ParsedPacket, serverSeq: Long, clientSeq: Long): ByteArray {
        val buf = ByteBuffer.allocate(40)

        val srcIp = parseIp(orig.destinationAddress)
        val dstIp = parseIp(orig.sourceAddress)

        buf.put(0x45.toByte()); buf.put(0x00)
        buf.putShort(40)
        buf.putShort(0x0001)
        buf.putShort(0x4000.toShort())
        buf.put(64); buf.put(6)
        buf.putShort(0x0000)
        buf.put(srcIp); buf.put(dstIp)

        buf.putShort(orig.destinationPort!!.toShort())
        buf.putShort(orig.sourcePort!!.toShort())
        buf.putInt((serverSeq and 0xFFFFFFFFL).toInt())
        buf.putInt((clientSeq and 0xFFFFFFFFL).toInt())
        buf.put(0x50.toByte()); buf.put(0x10.toByte())
        buf.putShort(65535.toShort())
        buf.putShort(0x0000); buf.putShort(0x0000)

        val packet = buf.array()
        writeChecksum(packet, 10, calculateChecksum(packet, 0, 20))
        writeChecksum(packet, 36, calculateTcpUdpChecksum(packet, srcIp, dstIp, 6, 20, 20))
        return packet
    }

    fun buildFinAck(orig: ParsedPacket, serverSeq: Long, clientSeq: Long): ByteArray {
        val buf = ByteBuffer.allocate(40)

        val srcIp = parseIp(orig.destinationAddress)
        val dstIp = parseIp(orig.sourceAddress)

        buf.put(0x45.toByte()); buf.put(0x00)
        buf.putShort(40)
        buf.putShort(0x0002)
        buf.putShort(0x4000.toShort())
        buf.put(64); buf.put(6)
        buf.putShort(0x0000)
        buf.put(srcIp); buf.put(dstIp)

        buf.putShort(orig.destinationPort!!.toShort())
        buf.putShort(orig.sourcePort!!.toShort())
        buf.putInt((serverSeq and 0xFFFFFFFFL).toInt())
        buf.putInt((clientSeq and 0xFFFFFFFFL).toInt())
        buf.put(0x50.toByte()); buf.put(0x11.toByte())
        buf.putShort(65535.toShort())
        buf.putShort(0x0000); buf.putShort(0x0000)

        val packet = buf.array()
        writeChecksum(packet, 10, calculateChecksum(packet, 0, 20))
        writeChecksum(packet, 36, calculateTcpUdpChecksum(packet, srcIp, dstIp, 6, 20, 20))
        return packet
    }

    fun buildRst(orig: ParsedPacket): ByteArray {
        val buf = ByteBuffer.allocate(40)

        val srcIp = parseIp(orig.destinationAddress)
        val dstIp = parseIp(orig.sourceAddress)

        buf.put(0x45.toByte()); buf.put(0x00)
        buf.putShort(40)
        buf.putShort(0x0003)
        buf.putShort(0x4000.toShort())
        buf.put(64); buf.put(6)
        buf.putShort(0x0000)
        buf.put(srcIp); buf.put(dstIp)

        buf.putShort(orig.destinationPort!!.toShort())
        buf.putShort(orig.sourcePort!!.toShort())
        buf.putInt(0)
        buf.putInt(((orig.sequenceNumber + 1) and 0xFFFFFFFFL).toInt())
        buf.put(0x50.toByte()); buf.put(0x14.toByte())
        buf.putShort(0)
        buf.putShort(0x0000); buf.putShort(0x0000)

        val packet = buf.array()
        writeChecksum(packet, 10, calculateChecksum(packet, 0, 20))
        writeChecksum(packet, 36, calculateTcpUdpChecksum(packet, srcIp, dstIp, 6, 20, 20))
        return packet
    }

    fun buildIpPacket(orig: ParsedPacket, data: ByteArray, serverSeq: Long = 0L, clientSeq: Long = 0L): ByteArray {
        val transportHeaderLen = when (orig.protocol) {
            6 -> 20  // в ответах всегда стандартный TCP-заголовок без опций
            17 -> 8
            else -> 0
        }
        val totalLen = 20 + transportHeaderLen + data.size
        val buf = ByteBuffer.allocate(totalLen)

        val srcIp = parseIp(orig.destinationAddress)
        val dstIp = parseIp(orig.sourceAddress)

        buf.put(0x45.toByte()); buf.put(0x00)
        buf.putShort(totalLen.toShort())
        buf.putShort(0x0001)
        buf.putShort(0x4000.toShort())
        buf.put(64); buf.put(orig.protocol.toByte())
        buf.putShort(0x0000)
        buf.put(srcIp); buf.put(dstIp)

        when (orig.protocol) {
            6 -> {
                buf.putShort(orig.destinationPort!!.toShort())
                buf.putShort(orig.sourcePort!!.toShort())
                buf.putInt((serverSeq and 0xFFFFFFFFL).toInt())
                buf.putInt((clientSeq and 0xFFFFFFFFL).toInt())
                buf.put(0x50.toByte()); buf.put(0x18.toByte())
                buf.putShort(65535.toShort())
                buf.putShort(0x0000); buf.putShort(0x0000)
            }
            17 -> {
                buf.putShort(orig.destinationPort!!.toShort())
                buf.putShort(orig.sourcePort!!.toShort())
                buf.putShort((8 + data.size).toShort())
                buf.putShort(0x0000)
            }
        }

        buf.put(data)
        val packet = buf.array()

        writeChecksum(packet, 10, calculateChecksum(packet, 0, 20))

        val transportLen = transportHeaderLen + data.size
        when (orig.protocol) {
            6 -> writeChecksum(packet, 36, calculateTcpUdpChecksum(packet, srcIp, dstIp, 6, 20, transportLen))
            17 -> writeChecksum(packet, 26, calculateTcpUdpChecksum(packet, srcIp, dstIp, 17, 20, transportLen))
        }

        return packet
    }

    fun calculateChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length - 1) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (length % 2 != 0) sum += (data[offset + length - 1].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    fun calculateTcpUdpChecksum(
        packet: ByteArray,
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        val pseudo = ByteArray(12 + transportLength)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0x00
        pseudo[9] = protocol.toByte()
        pseudo[10] = (transportLength shr 8).toByte()
        pseudo[11] = transportLength.toByte()
        System.arraycopy(packet, transportOffset, pseudo, 12, transportLength)
        return calculateChecksum(pseudo, 0, pseudo.size)
    }

    private fun parseIp(ip: String) = ip.split(".").map { it.toInt().toByte() }.toByteArray()

    private fun writeChecksum(packet: ByteArray, offset: Int, checksum: Int) {
        packet[offset] = (checksum shr 8).toByte()
        packet[offset + 1] = checksum.toByte()
    }
}
