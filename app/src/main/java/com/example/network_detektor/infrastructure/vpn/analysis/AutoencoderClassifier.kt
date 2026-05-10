package com.example.network_detektor.infrastructure.vpn.analysis

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.sqrt

class AutoencoderClassifier(private val context: Context) {

    private data class DenseLayer(
        val weights: Array<FloatArray>,  // [inSize][outSize]
        val biases: FloatArray,
        val relu: Boolean,
    )

    private data class BNLayer(
        val gamma: FloatArray,
        val beta: FloatArray,
        val mean: FloatArray,
        val variance: FloatArray,
        val epsilon: Float,
    )

    private sealed class Layer {
        class Dense(val d: DenseLayer) : Layer()
        class BN(val b: BNLayer) : Layer()
    }

    private var layers: List<Layer>        = emptyList()
    private var modelFeatureNames: List<String> = emptyList()
    private var scalerFeatureNames: List<String> = emptyList()
    private var scalerCenter: FloatArray   = floatArrayOf()
    private var scalerScale: FloatArray    = floatArrayOf()
    private var anomalyThreshold: Float    = Float.NaN
    private var clipSigma: Float           = 5.0f
    private var loaded                     = false

    companion object {
        private const val TAG = "AutoencoderClassifier"
        private const val ASSET = "autoencoder.json"
    }

    fun load() {
        try {
            val json = context.assets.open(ASSET).bufferedReader().readText()
            val obj  = JSONObject(json)

            modelFeatureNames  = obj.getJSONArray("feature_names").toStringList()
            anomalyThreshold   = obj.getDouble("threshold").toFloat()
            clipSigma          = obj.optDouble("clip_sigma", 5.0).toFloat()

            val scaler         = obj.getJSONObject("scaler")
            scalerFeatureNames = scaler.getJSONArray("feature_names").toStringList()
            scalerCenter       = scaler.getJSONArray("center").toFloatArray()
            scalerScale        = scaler.getJSONArray("scale").toFloatArray()

            layers = obj.getJSONArray("layers").let { arr ->
                buildList {
                    for (i in 0 until arr.length()) {
                        val l = arr.getJSONObject(i)
                        when (l.getString("type")) {
                            "Dense" -> add(Layer.Dense(parseDense(l)))
                            "BatchNormalization" -> add(Layer.BN(parseBN(l)))
                        }
                    }
                }
            }

            loaded = true
            Log.i(TAG, "Loaded: ${layers.size} layers | threshold=${"%.4f".format(anomalyThreshold)} | clip=±$clipSigma")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load $ASSET", e)
        }
    }

    fun analyze(
        stats: FlowStats,
        durationMs: Long,
        key: FlowKey,
        onAnomaly: (AnomalyEvent) -> Unit,
    ) {
        if (!loaded || stats.packetCount < 2) return
        val s = score(stats, durationMs)
        if (s > anomalyThreshold) {
            val delta = (s - anomalyThreshold)
            onAnomaly(
                AnomalyEvent(
                    type         = AnomalyType.AE_ANOMALY,
                    severity     = when {
                        delta > anomalyThreshold * 3.0f -> AnomalySeverity.HIGH
                        delta > anomalyThreshold * 1.0f -> AnomalySeverity.MEDIUM
                        else                            -> AnomalySeverity.LOW
                    },
                    flow          = key,
                    timestampMs   = System.currentTimeMillis(),
                    metricName    = "ae_log1p_mse",
                    metricValue   = s,
                    baselineMean  = anomalyThreshold,
                    zScore        = delta,
                )
            )
        }
    }

    fun score(stats: FlowStats, durationMs: Long): Float {
        val raw    = extractRawFeatures(stats, durationMs / 1000.0)
        val scaled = applyScaler(raw)
        val input  = selectAndClip(scaled)
        val recon  = forward(input)
        val mse    = input.indices.sumOf { i ->
            val diff = (input[i] - recon[i]).toDouble()
            diff * diff
        }.toFloat() / input.size
        return ln(1.0f + mse)
    }

    private fun extractRawFeatures(stats: FlowStats, durationSec: Double): Map<String, Double> {
        val dur  = durationSec.coerceAtLeast(0.000001)
        val bwdB = stats.bwdByteCount.toDouble()
        val fwdB = stats.fwdByteCount.toDouble()
        return mapOf(
            "duration"               to ln(1.0 + dur),
            "total_packets"          to ln(1.0 + stats.packetCount.toDouble()),
            "total_packets_fwd"      to stats.fwdPacketCount.toDouble(),
            "total_packets_bwd"      to stats.bwdPacketCount.toDouble(),
            "total_bytes"            to stats.byteCount.toDouble(),
            "total_bytes_fwd"        to fwdB,
            "total_bytes_bwd"        to bwdB,
            "packets_per_sec"        to stats.packetCount / dur,
            "bytes_per_sec"          to stats.byteCount / dur,
            "fwd_packet_size_mean"   to stats.fwdAvgPacketSize.toDouble(),
            "fwd_packet_size_std"    to stats.fwdStdPacketSize.toDouble(),
            "fwd_packet_size_max"    to 0.0,
            "fwd_packet_size_min"    to stats.fwdMinPacketSize.toDouble(),
            "bwd_packet_size_mean"   to stats.bwdAvgPacketSize.toDouble(),
            "bwd_packet_size_std"    to stats.bwdStdPacketSize.toDouble(),
            "bwd_packet_size_max"    to 0.0,
            "bwd_packet_size_min"    to stats.bwdMinPacketSize.toDouble(),
            "iat_mean"               to stats.avgInterArrivalMs / 1000.0,
            "iat_std"                to stats.stdInterArrivalMs / 1000.0,
            "iat_max"                to 0.0,
            "iat_min"                to stats.iatMinMs / 1000.0,
            "fwd_iat_mean"           to stats.fwdAvgIatMs / 1000.0,
            "fwd_iat_std"            to stats.fwdStdIatMs / 1000.0,
            "fwd_iat_max"            to 0.0,
            "fwd_iat_min"            to 0.0,
            "bwd_iat_mean"           to 0.0,
            "bwd_iat_std"            to stats.bwdStdIatMs / 1000.0,
            "bwd_iat_max"            to 0.0,
            "bwd_iat_min"            to 0.0,
            "ratio_fwd_bwd_packets"  to stats.ratioFwdBwdPackets.toDouble(),
            "ratio_fwd_bwd_bytes"    to if (bwdB == 0.0) fwdB else fwdB / bwdB,
            "syn_count"              to stats.synCount.toDouble(),
            "ack_count"              to stats.ackCount.toDouble(),
            "fin_count"              to stats.finCount.toDouble(),
            "rst_count"              to stats.rstCount.toDouble(),
            "psh_count"              to 0.0,
            "urg_count"              to 0.0,
        )
    }

    private fun applyScaler(raw: Map<String, Double>): Map<String, Double> {
        val out = raw.toMutableMap()
        scalerFeatureNames.forEachIndexed { i, name ->
            val v = raw[name] ?: 0.0
            out[name] = (v - scalerCenter[i]) / scalerScale[i]
        }
        return out
    }

    private fun selectAndClip(scaled: Map<String, Double>): FloatArray =
        FloatArray(modelFeatureNames.size) { i ->
            val v = (scaled[modelFeatureNames[i]] ?: 0.0).toFloat()
            v.coerceIn(-clipSigma, clipSigma)
        }

    private fun forward(input: FloatArray): FloatArray {
        var x = input
        for (layer in layers) {
            x = when (layer) {
                is Layer.Dense -> denseForward(x, layer.d)
                is Layer.BN    -> bnForward(x, layer.b)
            }
        }
        return x
    }

    private fun denseForward(x: FloatArray, d: DenseLayer): FloatArray {
        val out = FloatArray(d.biases.size) { j ->
            var s = d.biases[j]
            for (i in x.indices) s += x[i] * d.weights[i][j]
            if (d.relu) max(0f, s) else s
        }
        return out
    }

    private fun bnForward(x: FloatArray, b: BNLayer): FloatArray =
        FloatArray(x.size) { i ->
            val xNorm = (x[i] - b.mean[i]) / sqrt(b.variance[i] + b.epsilon)
            b.gamma[i] * xNorm + b.beta[i]
        }


    private fun parseDense(obj: JSONObject): DenseLayer {
        val wArr   = obj.getJSONArray("weights")   // [inSize][outSize]
        val inSize = wArr.length()
        val outSize = wArr.getJSONArray(0).length()
        val weights = Array(inSize) { i ->
            val row = wArr.getJSONArray(i)
            FloatArray(outSize) { j -> row.getDouble(j).toFloat() }
        }
        return DenseLayer(
            weights    = weights,
            biases     = obj.getJSONArray("biases").toFloatArray(),
            relu       = obj.getString("activation") == "relu",
        )
    }

    private fun parseBN(obj: JSONObject) = BNLayer(
        gamma    = obj.getJSONArray("gamma").toFloatArray(),
        beta     = obj.getJSONArray("beta").toFloatArray(),
        mean     = obj.getJSONArray("moving_mean").toFloatArray(),
        variance = obj.getJSONArray("moving_variance").toFloatArray(),
        epsilon  = obj.getDouble("epsilon").toFloat(),
    )

    private fun JSONArray.toStringList() = List(length()) { getString(it) }
    private fun JSONArray.toFloatArray()  = FloatArray(length()) { getDouble(it).toFloat() }
}
