package com.example.network_detektor.infrastructure.vpn.parser.models


data class ParsedPacket(
    val ipVersion: Int,
    val sourceAddress: String,
    val destinationAddress: String,
    val protocol: Int,
    val protocolName: String,
    val totalLength: Int,
    val headerLength: Int,
    val ttl: Int,
    val sourcePort: Int?,
    val destinationPort: Int?,
    val tcpFlags: Int?,
    val payloadLength: Int,
    val rawPayload: ByteArray,
    val tcpHeaderLength: Int = 20,
    val sequenceNumber: Long = 0L,
    val acknowledgmentNumber: Long = 0L,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as ParsedPacket

        if (ipVersion != other.ipVersion) return false
        if (sourceAddress != other.sourceAddress) return false
        if (destinationAddress != other.destinationAddress) return false
        if (protocol != other.protocol) return false
        if (protocolName != other.protocolName) return false
        if (totalLength != other.totalLength) return false
        if (headerLength != other.headerLength) return false
        if (ttl != other.ttl) return false
        if (sourcePort != other.sourcePort) return false
        if (destinationPort != other.destinationPort) return false
        if (tcpFlags != other.tcpFlags) return false
        if (payloadLength != other.payloadLength) return false
        if (!rawPayload.contentEquals(other.rawPayload)) return false
        if (sequenceNumber != other.sequenceNumber) return false
        if (acknowledgmentNumber != other.acknowledgmentNumber) return false

        return true
    }

    override fun hashCode(): Int {
        var result = ipVersion
        result = 31 * result + sourceAddress.hashCode()
        result = 31 * result + destinationAddress.hashCode()
        result = 31 * result + protocol
        result = 31 * result + protocolName.hashCode()
        result = 31 * result + totalLength
        result = 31 * result + headerLength
        result = 31 * result + ttl
        result = 31 * result + (sourcePort ?: 0)
        result = 31 * result + (destinationPort ?: 0)
        result = 31 * result + (tcpFlags ?: 0)
        result = 31 * result + payloadLength
        result = 31 * result + rawPayload.contentHashCode()
        result = 31 * result + sequenceNumber.hashCode()
        result = 31 * result + acknowledgmentNumber.hashCode()
        return result
    }
}