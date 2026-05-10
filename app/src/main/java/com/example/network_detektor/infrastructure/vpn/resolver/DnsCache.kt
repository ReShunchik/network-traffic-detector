package com.example.network_detektor.infrastructure.vpn.resolver

import android.util.Log
import java.util.concurrent.ConcurrentHashMap

class DnsCache {

    companion object {
        private const val TAG = "DnsCache"
        private const val MAX_ENTRIES = 2000
    }

    private val ipToHost = ConcurrentHashMap<String, String>()

    fun recordResponse(payload: ByteArray) {
        try {
            parseDnsResponse(payload)
        } catch (_: Exception) { /* Битый DNS-пакет — игнорируем */ }
    }

    fun resolve(ip: String): String? = ipToHost[ip]

    private fun parseDnsResponse(buf: ByteArray) {
        if (buf.size < 12) return

        val flags = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        if (flags and 0x8000 == 0) return  // QR=0 — это запрос, а не ответ

        val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        if (anCount == 0) return

        var pos = 12

        repeat(qdCount) {
            pos = skipName(buf, pos)
            pos += 4  // QTYPE + QCLASS
        }

        repeat(anCount) {
            if (pos >= buf.size) return
            val (hostname, afterName) = readName(buf, pos)
            pos = afterName
            if (pos + 10 > buf.size) return

            val type     = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val rdLength = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            pos += 10   // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)

            if (pos + rdLength > buf.size) return

            when (type) {
                1 -> {  // A-запись — IPv4
                    if (rdLength == 4 && hostname.isNotEmpty()) {
                        val ip = "${buf[pos].toInt() and 0xFF}.${buf[pos+1].toInt() and 0xFF}." +
                                 "${buf[pos+2].toInt() and 0xFF}.${buf[pos+3].toInt() and 0xFF}"
                        store(ip, hostname)
                    }
                }
                28 -> {  // AAAA-запись — IPv6
                    if (rdLength == 16 && hostname.isNotEmpty()) {
                        val ip = (0 until 8).joinToString(":") { i ->
                            "%x".format(((buf[pos + i*2].toInt() and 0xFF) shl 8) or (buf[pos + i*2 + 1].toInt() and 0xFF))
                        }
                        store(ip, hostname)
                    }
                }
                // CNAME (5) и другие пропускаем — запись A придёт следом
            }

            pos += rdLength
        }
    }

    private fun store(ip: String, hostname: String) {
        if (ipToHost.size >= MAX_ENTRIES) {
            ipToHost.keys().toList().take(MAX_ENTRIES / 2).forEach { ipToHost.remove(it) }
        }
        ipToHost[ip] = hostname.trimEnd('.')
        Log.d(TAG, "$ip → $hostname")
    }

    private fun readName(buf: ByteArray, startPos: Int): Pair<String, Int> {
        val labels = mutableListOf<String>()
        var pos = startPos
        var jumped = false
        var endPos = 0

        while (pos < buf.size) {
            val len = buf[pos].toInt() and 0xFF
            when {
                len == 0 -> {
                    if (!jumped) endPos = pos + 1
                    break
                }
                len and 0xC0 == 0xC0 -> {
                    if (!jumped) endPos = pos + 2
                    jumped = true
                    val offset = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                    pos = offset
                }
                else -> {
                    pos++
                    if (pos + len > buf.size) break
                    labels.add(String(buf, pos, len, Charsets.US_ASCII))
                    pos += len
                }
            }
        }

        return Pair(labels.joinToString("."), if (jumped) endPos else pos)
    }

    private fun skipName(buf: ByteArray, startPos: Int): Int {
        var pos = startPos
        while (pos < buf.size) {
            val len = buf[pos].toInt() and 0xFF
            when {
                len == 0      -> { pos++; break }
                len and 0xC0 == 0xC0 -> { pos += 2; break }
                else          -> pos += len + 1
            }
        }
        return pos
    }
}
