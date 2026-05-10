package com.example.network_detektor.infrastructure.vpn.analysis

import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import kotlin.math.sqrt

class FlowStats(val windowStartMs: Long) {

    var packetCount = 0L
        private set
    var byteCount = 0L
        private set

    private var sizeMean = 0.0
    private var sizeM2 = 0.0

    private var iaMean = 0.0
    private var iaM2 = 0.0
    private var iaCount = 0L
    private var lastPacketTimeMs = windowStartMs

    var synCount = 0; private set
    var ackCount = 0; private set
    var finCount = 0; private set
    var rstCount = 0; private set

    var packetsWithPayload = 0; private set

    var lastActivityMs = windowStartMs
        private set

    // «прямое» направление — то, у кого "src:port" ≤ "dst:port" (как в Python-версии)
    private var canonicalSrc: String? = null

    var fwdPacketCount = 0L; private set
    var bwdPacketCount = 0L; private set
    var fwdByteCount   = 0L; private set
    var bwdByteCount   = 0L; private set

    private var fwdSizeMean   = 0.0
    private var fwdSizeM2     = 0.0
    private var fwdSizeMinRaw = Double.MAX_VALUE

    private var bwdSizeMean   = 0.0
    private var bwdSizeM2     = 0.0
    private var bwdSizeMinRaw = Double.MAX_VALUE

    private var iatMinRaw = Double.MAX_VALUE

    private var fwdIaMean  = 0.0
    private var fwdIaM2    = 0.0
    private var fwdIaCount = 0L
    private var lastFwdMs  = 0L

    private var bwdIaMean  = 0.0
    private var bwdIaM2    = 0.0
    private var bwdIaCount = 0L
    private var lastBwdMs  = 0L

    fun update(packet: ParsedPacket, nowMs: Long) {
        packetCount++
        val size = packet.totalLength.toDouble()
        byteCount += packet.totalLength

        val src = "${packet.sourceAddress}:${packet.sourcePort ?: 0}"
        val dst = "${packet.destinationAddress}:${packet.destinationPort ?: 0}"
        if (canonicalSrc == null) canonicalSrc = if (src <= dst) src else dst
        val isFwd = src == canonicalSrc

        if (isFwd) {
            fwdPacketCount++
            fwdByteCount += packet.totalLength
            val d = size - fwdSizeMean
            fwdSizeMean += d / fwdPacketCount
            fwdSizeM2 += d * (size - fwdSizeMean)
            if (size < fwdSizeMinRaw) fwdSizeMinRaw = size
            if (lastFwdMs != 0L) {
                fwdIaCount++
                val ia = (nowMs - lastFwdMs).toDouble()
                val id = ia - fwdIaMean
                fwdIaMean += id / fwdIaCount
                fwdIaM2 += id * (ia - fwdIaMean)
            }
            lastFwdMs = nowMs
        } else {
            bwdPacketCount++
            bwdByteCount += packet.totalLength
            val d = size - bwdSizeMean
            bwdSizeMean += d / bwdPacketCount
            bwdSizeM2 += d * (size - bwdSizeMean)
            if (size < bwdSizeMinRaw) bwdSizeMinRaw = size
            if (lastBwdMs != 0L) {
                bwdIaCount++
                val ia = (nowMs - lastBwdMs).toDouble()
                val id = ia - bwdIaMean
                bwdIaMean += id / bwdIaCount
                bwdIaM2 += id * (ia - bwdIaMean)
            }
            lastBwdMs = nowMs
        }

        val sizeDelta = size - sizeMean
        sizeMean += sizeDelta / packetCount
        sizeM2 += sizeDelta * (size - sizeMean)

        if (packetCount > 1) {
            iaCount++
            val ia = (nowMs - lastPacketTimeMs).toDouble()
            if (ia < iatMinRaw) iatMinRaw = ia
            val iaDelta = ia - iaMean
            iaMean += iaDelta / iaCount
            iaM2 += iaDelta * (ia - iaMean)
        }
        lastPacketTimeMs = nowMs
        lastActivityMs = nowMs

        packet.tcpFlags?.let { f ->
            if (f and 0x02 != 0) synCount++
            if (f and 0x10 != 0) ackCount++
            if (f and 0x01 != 0) finCount++
            if (f and 0x04 != 0) rstCount++
        }

        if (packet.payloadLength > 0) packetsWithPayload++
    }

    val avgPacketSize: Float get() = sizeMean.toFloat()

    val stdPacketSize: Float get() =
        if (packetCount < 2) 0f else sqrt(sizeM2 / (packetCount - 1)).toFloat()

    val avgInterArrivalMs: Float get() = iaMean.toFloat()

    val stdInterArrivalMs: Float get() =
        if (iaCount < 2) 0f else sqrt(iaM2 / (iaCount - 1)).toFloat()

    val payloadRatio: Float get() =
        if (packetCount == 0L) 0f else packetsWithPayload.toFloat() / packetCount

    val synAckRatio: Float get() =
        if (ackCount == 0) synCount.toFloat() else synCount.toFloat() / ackCount

    val fwdAvgPacketSize: Float get() = fwdSizeMean.toFloat()

    val fwdStdPacketSize: Float get() =
        if (fwdPacketCount < 2) 0f else sqrt(fwdSizeM2 / (fwdPacketCount - 1)).toFloat()

    val fwdMinPacketSize: Float get() =
        if (fwdPacketCount == 0L) 0f else fwdSizeMinRaw.toFloat()

    val bwdAvgPacketSize: Float get() = bwdSizeMean.toFloat()

    val bwdStdPacketSize: Float get() =
        if (bwdPacketCount < 2) 0f else sqrt(bwdSizeM2 / (bwdPacketCount - 1)).toFloat()

    val bwdMinPacketSize: Float get() =
        if (bwdPacketCount == 0L) 0f else bwdSizeMinRaw.toFloat()

    val iatMinMs: Float get() =
        if (iaCount == 0L) 0f else iatMinRaw.toFloat()

    val fwdAvgIatMs: Float get() = fwdIaMean.toFloat()

    val fwdStdIatMs: Float get() =
        if (fwdIaCount < 2) 0f else sqrt(fwdIaM2 / (fwdIaCount - 1)).toFloat()

    val bwdStdIatMs: Float get() =
        if (bwdIaCount < 2) 0f else sqrt(bwdIaM2 / (bwdIaCount - 1)).toFloat()

    val ratioFwdBwdPackets: Float get() =
        if (bwdPacketCount == 0L) fwdPacketCount.toFloat()
        else fwdPacketCount.toFloat() / bwdPacketCount.toFloat()
}
