package com.example.network_detektor.infrastructure.vpn.tun

import android.util.Log
import com.example.network_detektor.infrastructure.vpn.parser.models.ParsedPacket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class TcpProxy(
    private val socketProtector: ((SocketChannel) -> Unit)? = null
) {

    companion object {
        private const val TAG = "TcpProxy"
    }

    private class TcpState(
        val channel: SocketChannel,
        clientIsn: Long,
    ) {
        val serverSeq = AtomicLong(1L)       // SYN съедает seq=0, следующий — 1
        val clientSeq = AtomicLong(clientIsn + 1)
    }

    private val connections = ConcurrentHashMap<String, TcpState>()
    private val pending = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())

    fun handlePacket(parsed: ParsedPacket, rawPacket: ByteArray, writer: PacketWriter) {
        val srcPort = parsed.sourcePort ?: return
        val dstPort = parsed.destinationPort ?: return
        val key = "$srcPort:$dstPort:${parsed.destinationAddress}"

        try {
            when {
                isSynOnly(parsed) -> {
                    if (pending.add(key)) {
                        Log.d(TAG, "NEW: $key")
                        Thread {
                            openConnection(key, parsed, dstPort, writer)
                            pending.remove(key)
                        }.apply { name = "Connect-$key"; isDaemon = true; start() }
                    }
                }
                isFinOrRst(parsed) -> {
                    Log.d(TAG, "CLOSE: $key")
                    connections.remove(key)?.channel?.close()
                }
                parsed.payloadLength > 0 -> {
                    val state = connections[key] ?: return
                    val newClientSeq = (parsed.sequenceNumber + parsed.payloadLength) and 0xFFFFFFFFL
                    state.clientSeq.set(newClientSeq)
                    writer.write(IpPacketBuilder.buildAck(parsed, state.serverSeq.get(), newClientSeq))
                    val payload = parsed.rawPayload.copyOf()
                    Thread {
                        try {
                            val buf = ByteBuffer.wrap(payload)
                            while (buf.hasRemaining()) state.channel.write(buf)
                        } catch (e: Exception) {
                            Log.e(TAG, "Write to server failed $key: ${e.message}")
                            connections.remove(key)?.channel?.close()
                        }
                    }.apply { isDaemon = true; start() }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error $key: ${e.message}")
            connections.remove(key)?.channel?.close()
        }
    }

    fun stop() {
        connections.values.forEach { try { it.channel.close() } catch (e: Exception) {} }
        connections.clear()
    }

    private fun openConnection(
        key: String,
        parsed: ParsedPacket,
        dstPort: Int,
        writer: PacketWriter
    ) {
        try {
            val channel = SocketChannel.open()
            channel.configureBlocking(true)
            socketProtector?.invoke(channel)
            channel.connect(InetSocketAddress(parsed.destinationAddress, dstPort))

            val clientIsn = parsed.sequenceNumber
            val state = TcpState(channel, clientIsn)
            connections[key] = state
            Log.d(TAG, "Connected: $key")

            writer.write(IpPacketBuilder.buildSynAck(parsed, clientIsn))

            if (parsed.payloadLength > 0) {
                state.clientSeq.addAndGet(parsed.payloadLength.toLong())
                channel.write(ByteBuffer.wrap(parsed.rawPayload))
            }

            startResponseReader(key, state, parsed, writer)
        } catch (e: Exception) {
            Log.e(TAG, "Connect failed $key: ${e.message}")
            try {
                writer.write(IpPacketBuilder.buildRst(parsed))
            } catch (ignored: Exception) {}
        }
    }

    private fun startResponseReader(
        key: String,
        state: TcpState,
        original: ParsedPacket,
        writer: PacketWriter
    ) {
        Thread {
            var totalRead = 0L
            try {
                val buffer = ByteBuffer.allocate(1460)  // 1460 = MTU 1500 − 20 IP − 20 TCP
                while (state.channel.isOpen) {
                    buffer.clear()
                    val bytesRead = state.channel.read(buffer)
                    when {
                        bytesRead == -1 -> break
                        bytesRead > 0 -> {
                            totalRead += bytesRead
                            buffer.flip()
                            val data = ByteArray(bytesRead)
                            buffer.get(data)
                            val seq = state.serverSeq.getAndAdd(bytesRead.toLong())
                            val ack = state.clientSeq.get()
                            writer.write(IpPacketBuilder.buildIpPacket(original, data, seq, ack))
                        }
                    }
                }
            } catch (e: Exception) {
                Log.d(TAG, "$key: ${e.message}")
            } finally {
                connections.remove(key)
                try {
                    writer.write(IpPacketBuilder.buildFinAck(original, state.serverSeq.getAndIncrement(), state.clientSeq.get()))
                } catch (e: Exception) {}
                try { state.channel.close() } catch (e: Exception) {}
                Log.d(TAG, "$key closed, total: $totalRead")
            }
        }.apply {
            name = "Proxy-$key"
            isDaemon = true
            start()
        }
    }

    private fun isSynOnly(p: ParsedPacket): Boolean {
        val f = p.tcpFlags ?: return false
        return (f and 0x02) != 0 && (f and 0x10) == 0
    }

    private fun isFinOrRst(p: ParsedPacket): Boolean {
        val f = p.tcpFlags ?: return false
        return (f and 0x01) != 0 || (f and 0x04) != 0
    }
}
