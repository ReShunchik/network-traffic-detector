package com.example.network_detektor.infrastructure.vpn.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.example.network_detektor.infrastructure.vpn.data.AnomalyFileRepository
import com.example.network_detektor.infrastructure.vpn.data.PacketFileRepository
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalySeverity
import com.example.network_detektor.infrastructure.vpn.analysis.FlowAggregator
import com.example.network_detektor.infrastructure.vpn.analysis.FlowKey
import com.example.network_detektor.infrastructure.vpn.analysis.AutoencoderClassifier
import com.example.network_detektor.infrastructure.vpn.analysis.StatisticalDetector
import com.example.network_detektor.infrastructure.vpn.engine.PacketStorage
import com.example.network_detektor.infrastructure.vpn.parser.PacketParser
import com.example.network_detektor.infrastructure.vpn.tun.PacketReader
import com.example.network_detektor.infrastructure.vpn.tun.PacketWriter
import com.example.network_detektor.infrastructure.vpn.tun.TcpProxy
import com.example.network_detektor.infrastructure.vpn.tun.UdpProxy
import com.example.network_detektor.infrastructure.vpn.resolver.AppResolver
import com.example.network_detektor.infrastructure.vpn.resolver.DnsCache
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

class TrafficAnalyzerVpn : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var running = false
    private lateinit var parser: PacketParser
    private lateinit var storage: PacketStorage
    private lateinit var notificationManager: VpnNotificationManager
    private lateinit var tcpProxy: TcpProxy
    private lateinit var udpProxy: UdpProxy
    private lateinit var flowAggregator: FlowAggregator
    private lateinit var detector: StatisticalDetector
    private lateinit var aeClassifier: AutoencoderClassifier
    private lateinit var appResolver: AppResolver
    private lateinit var anomalyRepository: AnomalyFileRepository
    private val dnsCache = DnsCache()

    override fun onCreate() {
        super.onCreate()
        parser = PacketParser()
        storage = PacketStorage(PacketFileRepository(this))
        notificationManager = VpnNotificationManager(this)
        anomalyRepository = AnomalyFileRepository(this)
        if (recentAnomalies.isEmpty()) {
            anomalyRepository.loadRecent(MAX_RECENT).forEach { recentAnomalies.add(it) }
        }
        detector = StatisticalDetector(
            zScoreThreshold = 3.0f,
            minSamples = 5,
            onAnomalyDetected = ::onAnomalyDetected,
        )
        aeClassifier = AutoencoderClassifier(this).also { it.load() }
        appResolver = AppResolver(this)
        flowAggregator = FlowAggregator(
            windowSeconds = 60L,
            onFeaturesReady = { features ->
                features.forEach { f -> Log.d(TAG, "Flow: $f") }
                detector.analyze(features)
            },
            onRawStatsReady = { snapshot, durationMs ->
                snapshot.forEach { (key, stats) ->
                    aeClassifier.analyze(stats, durationMs, key, ::onAnomalyDetected)
                }
            },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") { stopVpn(); return START_NOT_STICKY }
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        if (running) return

        tcpProxy = TcpProxy { channel -> protect(channel.socket()) }
        udpProxy = UdpProxy(
            socketProtector = { channel -> protect(channel.socket()) },
            dnsCache = dnsCache,
        )

        val builder = Builder()
            .setSession("Traffic Analyzer")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("8.8.4.4")
            .setMtu(1500)
            .setBlocking(true)

        vpnInterface = builder.establish()
        if (vpnInterface == null) {
            Log.e(TAG, "VPN interface is null — пользователь не выдал разрешение?")
            stopSelf()
            return
        }

        val fd = vpnInterface!!.fileDescriptor
        val reader = PacketReader(fd)
        val writer = PacketWriter(fd)

        running = true
        notificationManager.show()
        flowAggregator.start()
        udpProxy.start(writer)
        startPacketLoop(reader, writer)
    }

    private fun startPacketLoop(reader: PacketReader, writer: PacketWriter) {
        Thread {
            while (running) {
                val packet = reader.read() ?: continue
                val parsed = parser.parse(packet)

                if (parsed != null) {
                    appResolver.cacheIfAbsent(FlowKey.from(parsed))
                    storage.savePacket(parsed)
                    flowAggregator.onPacket(parsed)
                    when (parsed.protocol) {
                        6  -> tcpProxy.handlePacket(parsed, packet, writer)
                        17 -> udpProxy.handlePacket(parsed)
                        else -> writer.write(packet)
                    }
                    val count = packetCount.incrementAndGet()
                    if (count % 1000 == 0L) {
                        Log.d(TAG, "Packets: $count")
                        notificationManager.update(count, anomalyCount.get())
                    }
                }
            }
        }.apply { name = "VPN"; start() }
    }

    private fun stopVpn() {
        running = false
        packetCount.set(0)
        anomalyCount.set(0)
        recentAnomalies.clear()
        flowAggregator.stop()
        tcpProxy.stop()
        udpProxy.stop()
        vpnInterface?.close()
        vpnInterface = null
        notificationManager.hide()
        storage.stopPacket()
        stopSelf()
    }

    override fun onDestroy() {
        if (running) stopVpn()
        super.onDestroy()
    }

    private fun onAnomalyDetected(event: AnomalyEvent) {
        val appName  = appResolver.resolve(event.flow)
        val hostname = dnsCache.resolve(event.flow.dstAddress)
        val enriched = event.copy(
            appName  = appName  ?: event.appName,
            hostname = hostname ?: event.hostname,
        )
        Log.w(TAG, "ANOMALY: $enriched")
        anomalyRepository.save(enriched)
        val total = anomalyCount.incrementAndGet()
        recentAnomalies.add(0, enriched)
        if (recentAnomalies.size > MAX_RECENT) recentAnomalies.removeAt(recentAnomalies.size - 1)
        notificationManager.update(packetCount.get(), total)
        if (enriched.severity == AnomalySeverity.HIGH) {
            notificationManager.showAnomalyAlert(enriched)
        }
    }

    companion object {
        const val TAG = "TrafficAnalyzerVPN"
        private const val MAX_RECENT = 50

        val packetCount = AtomicLong(0)
        val anomalyCount = AtomicLong(0)
        val recentAnomalies = CopyOnWriteArrayList<AnomalyEvent>()
    }
}
