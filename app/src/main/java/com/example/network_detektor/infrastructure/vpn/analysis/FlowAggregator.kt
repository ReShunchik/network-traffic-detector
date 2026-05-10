package com.example.network_detektor.infrastructure.vpn.analysis

import android.util.Log
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class FlowAggregator(
    private val windowSeconds: Long = 60L,
    private val onFeaturesReady: (List<FlowFeatures>) -> Unit,
    private val onRawStatsReady: ((snapshot: Map<FlowKey, FlowStats>, durationMs: Long) -> Unit)? = null,
) {
    companion object {
        private const val TAG = "FlowAggregator"
    }

    private val activeFlows = AtomicReference(ConcurrentHashMap<FlowKey, FlowStats>())
    private val windowStartMs = AtomicLong(System.currentTimeMillis())

    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "FlowAggregator").also { it.isDaemon = true }
    }
    private var flushTask: ScheduledFuture<*>? = null

    fun start() {
        windowStartMs.set(System.currentTimeMillis())
        flushTask = scheduler.scheduleAtFixedRate(
            ::flush,
            windowSeconds,
            windowSeconds,
            TimeUnit.SECONDS,
        )
        Log.d(TAG, "Started — window=${windowSeconds}s")
    }

    fun stop() {
        flushTask?.cancel(false)
        scheduler.shutdown()
        flush()  // сбрасываем накопленное перед остановкой
        Log.d(TAG, "Stopped")
    }

    fun onPacket(packet: ParsedPacket) {
        val key = FlowKey.from(packet)
        val nowMs = System.currentTimeMillis()
        activeFlows.get()
            .getOrPut(key) { FlowStats(nowMs) }
            .update(packet, nowMs)
    }

    // -------------------------------------------------------------------------

    private fun flush() {
        val nowMs = System.currentTimeMillis()
        val windowStart = windowStartMs.getAndSet(nowMs)

        // Атомарно подменяем карту — новые пакеты пойдут в свежую карту,
        // старую безопасно читаем для вычисления фич
        val snapshot = activeFlows.getAndSet(ConcurrentHashMap())

        if (snapshot.isEmpty()) return

        val features = snapshot.mapNotNull { (key, stats) ->
            if (stats.packetCount == 0L) return@mapNotNull null
            FlowFeatures.from(key, stats, windowStart, nowMs)
        }

        if (features.isEmpty()) return

        val durationMs = nowMs - windowStart
        Log.d(TAG, "Window flushed: ${features.size} flows over ${durationMs}ms")

        try {
            onFeaturesReady(features)
        } catch (e: Exception) {
            Log.e(TAG, "onFeaturesReady error", e)
        }

        try {
            onRawStatsReady?.invoke(snapshot, durationMs)
        } catch (e: Exception) {
            Log.e(TAG, "onRawStatsReady error", e)
        }
    }
}
