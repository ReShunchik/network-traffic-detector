package com.example.network_detektor.infrastructure.vpn.tun

import android.util.Log
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import com.example.network_detektor.infrastructure.vpn.resolver.DnsCache
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue

class UdpProxy(
    private val socketProtector: ((DatagramChannel) -> Unit)? = null,
    private val dnsCache: DnsCache? = null,
) {

    companion object {
        private const val TAG = "UdpProxy"
    }

    private var selector = Selector.open()
    private val sessions = ConcurrentHashMap<String, DatagramChannel>()

    // Регистрации накапливаются здесь и применяются из selector-потока,
    // чтобы не блокировать главный VPN-поток на lockAndDoSelect.
    private val pendingRegistrations = ConcurrentLinkedQueue<Pair<DatagramChannel, ParsedPacket>>()

    fun start(writer: PacketWriter) {
        Thread { runResponseLoop(writer) }.apply {
            name = "UDP-Selector"
            isDaemon = true
            start()
        }
    }

    fun stop() {
        try { selector.close() } catch (e: Exception) {}
        sessions.values.forEach { try { it.close() } catch (e: Exception) {} }
        sessions.clear()
    }

    fun handlePacket(parsed: ParsedPacket) {
        val dstPort = parsed.destinationPort ?: return
        val key = "${parsed.sourceAddress}:${parsed.sourcePort}->${parsed.destinationAddress}:$dstPort"

        try {
            val channel = sessions.getOrPut(key) {
                val ch = DatagramChannel.open()
                socketProtector?.invoke(ch)
                ch.configureBlocking(false)
                ch.connect(InetSocketAddress(parsed.destinationAddress, dstPort))
                // Постановка в очередь + wakeup — без блокировки главного потока
                pendingRegistrations.add(Pair(ch, parsed))
                selector.wakeup()
                ch
            }
            if (parsed.payloadLength > 0) {
                channel.write(ByteBuffer.wrap(parsed.rawPayload))
            }
        } catch (e: Exception) {
            Log.e(TAG, "UDP error: ${e.message}")
            sessions.remove(key)?.close()
        }
    }

    private fun runResponseLoop(writer: PacketWriter) {
        val buf = ByteBuffer.allocate(4096)

        while (selector.isOpen) {
            try {
                // Регистрируем новые каналы до select(), пока lock свободен
                var reg = pendingRegistrations.poll()
                while (reg != null) {
                    try {
                        reg.first.register(selector, SelectionKey.OP_READ, reg.second)
                    } catch (e: Exception) {
                        Log.e(TAG, "Register failed: ${e.message}")
                    }
                    reg = pendingRegistrations.poll()
                }

                if (selector.select(100) == 0) continue

                val keys = selector.selectedKeys().iterator()
                while (keys.hasNext()) {
                    val key = keys.next()
                    keys.remove()
                    if (!key.isReadable) continue

                    val channel = key.channel() as DatagramChannel
                    val packet = key.attachment() as ParsedPacket

                    try {
                        buf.clear()
                        val received = channel.read(buf)
                        if (received > 0) {
                            buf.flip()
                            val data = ByteArray(received)
                            buf.get(data)
                            if (packet.destinationPort == 53) dnsCache?.recordResponse(data)
                            writer.write(IpPacketBuilder.buildIpPacket(packet, data))
                        }
                    } catch (e: Exception) {
                        Log.e(TAG, "UDP read error: ${e.message}")
                    }
                }
            } catch (e: Exception) {
                if (selector.isOpen) Log.e(TAG, "Selector error: ${e.message}")
            }
        }
    }
}
