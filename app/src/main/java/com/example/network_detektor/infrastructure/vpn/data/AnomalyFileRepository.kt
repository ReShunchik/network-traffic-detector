package com.example.network_detektor.infrastructure.vpn.data

import android.content.Context
import android.util.Log
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalySeverity
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyType
import com.example.network_detektor.infrastructure.vpn.analysis.FlowKey
import org.json.JSONObject
import java.io.File

class AnomalyFileRepository(context: Context) {

    private val file = File(context.filesDir, "anomaly_log.jsonl")
    private var writesSinceLastTrim = 0

    companion object {
        private const val TAG = "AnomalyFileRepo"
        private const val MAX_ENTRIES = 1000
        private const val TRIM_EVERY  = 100
    }

    fun save(event: AnomalyEvent) {
        try {
            file.appendText(event.toJsonLine() + "\n")
            if (++writesSinceLastTrim >= TRIM_EVERY) {
                writesSinceLastTrim = 0
                trimIfNeeded()
            }
        } catch (e: Exception) {
            Log.e(TAG, "save failed", e)
        }
    }

    /** Возвращает последние [limit] событий, новейшие первыми. */
    fun loadRecent(limit: Int = 50): List<AnomalyEvent> {
        if (!file.exists()) return emptyList()
        return try {
            file.readLines()
                .filter { it.isNotBlank() }
                .takeLast(limit)
                .reversed()
                .mapNotNull { parseLine(it) }
        } catch (e: Exception) {
            Log.e(TAG, "load failed", e)
            emptyList()
        }
    }

    private fun trimIfNeeded() {
        try {
            val lines = file.readLines().filter { it.isNotBlank() }
            if (lines.size > MAX_ENTRIES) {
                file.writeText(lines.takeLast(MAX_ENTRIES).joinToString("\n") + "\n")
                Log.d(TAG, "Trimmed to $MAX_ENTRIES entries")
            }
        } catch (e: Exception) {
            Log.e(TAG, "trim failed", e)
        }
    }

    //Сериализация

    private fun AnomalyEvent.toJsonLine(): String = JSONObject().run {
        put("t",  type.name)
        put("s",  severity.name)
        put("sa", flow.srcAddress)
        put("sp", flow.srcPort)
        put("da", flow.dstAddress)
        put("dp", flow.dstPort)
        put("p",  flow.protocol)
        put("ts", timestampMs)
        put("m",  metricName)
        put("v",  metricValue.toDouble())
        put("b",  baselineMean.toDouble())
        put("z",  zScore.toDouble())
        if (appName  != null) put("a", appName)
        if (hostname != null) put("h", hostname)
        toString()
    }

    private fun parseLine(line: String): AnomalyEvent? = try {
        val o = JSONObject(line)
        AnomalyEvent(
            type         = AnomalyType.valueOf(o.getString("t")),
            severity     = AnomalySeverity.valueOf(o.getString("s")),
            flow         = FlowKey(
                srcAddress = o.getString("sa"),
                srcPort    = o.getInt("sp"),
                dstAddress = o.getString("da"),
                dstPort    = o.getInt("dp"),
                protocol   = o.getInt("p"),
            ),
            timestampMs  = o.getLong("ts"),
            metricName   = o.getString("m"),
            metricValue  = o.getDouble("v").toFloat(),
            baselineMean = o.getDouble("b").toFloat(),
            zScore       = o.getDouble("z").toFloat(),
            appName      = if (o.has("a")) o.getString("a") else null,
            hostname     = if (o.has("h")) o.getString("h") else null,
        )
    } catch (e: Exception) {
        Log.d(TAG, "parse error: ${e.message}")
        null
    }
}
