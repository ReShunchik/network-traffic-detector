package com.example.network_detektor.infrastructure.vpn.analysis

/**
 * Вычисленные фичи одного потока за одно временное окно.
 * Готовы к передаче в детектор аномалий.
 */
data class FlowFeatures(
    val key: FlowKey,

    // Временное окно
    val windowStartMs: Long,
    val windowEndMs: Long,
    val durationMs: Long,

    // Объём
    val packetCount: Long,
    val byteCount: Long,
    val packetsPerSecond: Float,
    val bytesPerSecond: Float,

    // Размер пакетов
    val avgPacketSize: Float,
    val stdPacketSize: Float,

    // Временны́е паттерны
    val avgInterArrivalMs: Float,
    val stdInterArrivalMs: Float,    // низкое значение → регулярный beacon

    // TCP флаги
    val synCount: Int,
    val ackCount: Int,
    val finCount: Int,
    val rstCount: Int,
    val synAckRatio: Float,          // высокое → SYN flood / stealth scan

    // Нагрузка
    val payloadRatio: Float,         // близко к 0 → много пустых пакетов
) {
    companion object {
        fun from(key: FlowKey, stats: FlowStats, windowStartMs: Long, windowEndMs: Long): FlowFeatures {
            val durationMs = (windowEndMs - windowStartMs).coerceAtLeast(1L)
            val durationSec = durationMs / 1000f

            return FlowFeatures(
                key = key,
                windowStartMs = windowStartMs,
                windowEndMs = windowEndMs,
                durationMs = durationMs,
                packetCount = stats.packetCount,
                byteCount = stats.byteCount,
                packetsPerSecond = stats.packetCount / durationSec,
                bytesPerSecond = stats.byteCount / durationSec,
                avgPacketSize = stats.avgPacketSize,
                stdPacketSize = stats.stdPacketSize,
                avgInterArrivalMs = stats.avgInterArrivalMs,
                stdInterArrivalMs = stats.stdInterArrivalMs,
                synCount = stats.synCount,
                ackCount = stats.ackCount,
                finCount = stats.finCount,
                rstCount = stats.rstCount,
                synAckRatio = stats.synAckRatio,
                payloadRatio = stats.payloadRatio,
            )
        }
    }

    override fun toString(): String =
        "[$key] pkts=$packetCount bps=${"%.0f".format(bytesPerSecond)} " +
        "avgSize=${"%.0f".format(avgPacketSize)} " +
        "ia=${"%.1f".format(avgInterArrivalMs)}±${"%.1f".format(stdInterArrivalMs)}ms " +
        "syn/ack=${"%.2f".format(synAckRatio)} payload=${"%.0f".format(payloadRatio * 100)}%"
}
