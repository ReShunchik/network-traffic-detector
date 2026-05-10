package com.example.network_detektor.infrastructure.vpn.analysis

import android.util.Log
import kotlin.math.abs
import kotlin.math.sqrt

class StatisticalDetector(
    private val zScoreThreshold: Float = 3.0f,
    private val minSamples: Int = 5,
    private val maxTrackedFlows: Int = 500,
    private val onAnomalyDetected: (AnomalyEvent) -> Unit,
) {
    companion object {
        private const val TAG = "StatisticalDetector"
    }

    // LRU-кэш базовых линий: вытесняет наименее используемые потоки
    private val baselines: LinkedHashMap<FlowKey, FlowBaseline> =
        object : LinkedHashMap<FlowKey, FlowBaseline>(64, 0.75f, true) {
            override fun removeEldestEntry(
                eldest: MutableMap.MutableEntry<FlowKey, FlowBaseline>
            ) = size > maxTrackedFlows
        }

    @Synchronized
    fun analyze(features: List<FlowFeatures>) {
        features.forEach { f ->
            val baseline = baselines.getOrPut(f.key) { FlowBaseline() }

            // Сначала проверяем, потом обновляем базу
            val events = baseline.check(f, zScoreThreshold)
            baseline.update(f)

            events.forEach { event ->
                Log.w(TAG, event.toString())
                try {
                    onAnomalyDetected(event)
                } catch (e: Exception) {
                    Log.e(TAG, "onAnomalyDetected error", e)
                }
            }
        }
    }

    // алгоритм Велфорда — считаем среднее и дисперсию без хранения истории
    private class MetricBaseline {
        var count = 0L
            private set
        private var mean = 0.0
        private var m2 = 0.0

        fun update(value: Float) {
            count++
            val delta = value - mean
            mean += delta / count
            m2 += delta * (value - mean)
        }

        val currentMean: Float get() = mean.toFloat()

        private val stdDev: Double
            get() = if (count < 2) Double.MAX_VALUE else sqrt(m2 / (count - 1))

        fun zScore(value: Float): Float {
            val std = stdDev
            return if (std < 1e-6) 0f else ((value - mean) / std).toFloat()
        }
    }

    private inner class FlowBaseline {
        val packetsPerSecond  = MetricBaseline()
        val bytesPerSecond    = MetricBaseline()
        val synAckRatio       = MetricBaseline()
        val stdInterArrivalMs = MetricBaseline()
        val payloadRatio      = MetricBaseline()
        val avgPacketSize     = MetricBaseline()

        val hasEnoughData: Boolean
            get() = packetsPerSecond.count >= minSamples

        fun update(f: FlowFeatures) {
            packetsPerSecond.update(f.packetsPerSecond)
            bytesPerSecond.update(f.bytesPerSecond)
            synAckRatio.update(f.synAckRatio)
            stdInterArrivalMs.update(f.stdInterArrivalMs)
            payloadRatio.update(f.payloadRatio)
            avgPacketSize.update(f.avgPacketSize)
        }

        fun check(f: FlowFeatures, threshold: Float): List<AnomalyEvent> {
            if (!hasEnoughData) return emptyList()

            val events = mutableListOf<AnomalyEvent>()
            val now = System.currentTimeMillis()

            fun event(
                type: AnomalyType,
                severity: AnomalySeverity,
                metricName: String,
                metricValue: Float,
                baseline: MetricBaseline,
                z: Float,
            ) = AnomalyEvent(
                type = type,
                severity = severity,
                flow = f.key,
                timestampMs = now,
                metricName = metricName,
                metricValue = metricValue,
                baselineMean = baseline.currentMean,
                zScore = z,
            )

            val zPPS = packetsPerSecond.zScore(f.packetsPerSecond)
            if (zPPS > threshold) {
                val severity = if (zPPS > threshold + 2) AnomalySeverity.HIGH else AnomalySeverity.MEDIUM
                events += event(AnomalyType.PACKET_FLOOD, severity,
                    "packetsPerSecond", f.packetsPerSecond, packetsPerSecond, zPPS)
            }

            val zBPS = bytesPerSecond.zScore(f.bytesPerSecond)
            if (zBPS > threshold) {
                val severity = if (zBPS > threshold + 2) AnomalySeverity.HIGH else AnomalySeverity.MEDIUM
                events += event(AnomalyType.TRAFFIC_SPIKE, severity,
                    "bytesPerSecond", f.bytesPerSecond, bytesPerSecond, zBPS)
            }

            // проверяем только если есть хоть какое-то количество SYN
            if (f.synCount >= 5) {
                val zSYN = synAckRatio.zScore(f.synAckRatio)
                if (zSYN > threshold) {
                    events += event(AnomalyType.SYN_FLOOD, AnomalySeverity.HIGH,
                        "synAckRatio", f.synAckRatio, synAckRatio, zSYN)
                }
            }

            // аномально низкий разброс интервалов — признак beacon
            if (f.packetCount >= 20) {
                val zIA = stdInterArrivalMs.zScore(f.stdInterArrivalMs)
                if (zIA < -abs(threshold)) {  // аномально НИЗКОЕ отклонение
                    events += event(AnomalyType.C2_BEACON, AnomalySeverity.MEDIUM,
                        "stdInterArrivalMs", f.stdInterArrivalMs, stdInterArrivalMs, zIA)
                }
            }

            val zPR = payloadRatio.zScore(f.payloadRatio)
            if (zPR < -abs(threshold) && f.packetsPerSecond > packetsPerSecond.currentMean) {
                events += event(AnomalyType.EMPTY_PACKET_FLOOD, AnomalySeverity.LOW,
                    "payloadRatio", f.payloadRatio, payloadRatio, zPR)
            }

            val zPS = avgPacketSize.zScore(f.avgPacketSize)
            if (abs(zPS) > threshold + 1) {  // порог чуть выше, меньше шума
                events += event(AnomalyType.UNUSUAL_PACKET_SIZE, AnomalySeverity.LOW,
                    "avgPacketSize", f.avgPacketSize, avgPacketSize, zPS)
            }

            return events
        }
    }
}
