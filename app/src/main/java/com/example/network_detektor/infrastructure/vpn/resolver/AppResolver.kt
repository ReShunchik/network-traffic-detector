package com.example.network_detektor.infrastructure.vpn.resolver

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import android.util.Log
import com.example.network_detektor.infrastructure.vpn.analysis.FlowKey
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class AppResolver(private val context: Context) {

    companion object {
        private const val TAG = "AppResolver"
        private const val MAX_ATTEMPTS = 5
        private const val LOCAL_ADDRS_TTL_MS = 30_000L
    }

    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val pm = context.packageManager

    private val portCache    = ConcurrentHashMap<Long, String>()        // (protocol|port) → appName
    private val uidCache     = ConcurrentHashMap<Int, String>()         // uid → appName
    private val attemptCount = ConcurrentHashMap<Long, AtomicInteger>() // сколько раз пробовали

    // Кеш локальных IPv4-адресов — перечисление интерфейсов дорогое, делаем редко
    @Volatile private var localAddrs: List<Inet4Address> = emptyList()
    @Volatile private var localAddrsFetchedAt = 0L

    fun cacheIfAbsent(flow: FlowKey) {
        val key = cacheKey(flow)
        if (portCache.containsKey(key)) return

        val counter = attemptCount.getOrPut(key) { AtomicInteger(0) }
        if (counter.incrementAndGet() > MAX_ATTEMPTS) return

        val uid = resolveViaApi(flow) ?: resolveViaProc(flow.srcPort, flow.protocol)
        if (uid != null && uid >= 0) {
            val name = uidCache[uid] ?: getAppName(uid)?.also { uidCache[uid] = it }
            if (name != null) {
                portCache[key] = name
                attemptCount.remove(key)
            }
        }
    }

    fun resolve(flow: FlowKey): String? = portCache[cacheKey(flow)]

    private fun cacheKey(flow: FlowKey): Long =
        flow.protocol.toLong().shl(16) or (flow.srcPort.toLong() and 0xFFFFL)

    private fun resolveViaApi(flow: FlowKey): Int? {
        val proto = when (flow.protocol) {
            6  -> OsConstants.IPPROTO_TCP
            17 -> OsConstants.IPPROTO_UDP
            else -> return null
        }
        val remote = runCatching {
            InetSocketAddress(InetAddress.getByName(flow.dstAddress), flow.dstPort)
        }.getOrNull() ?: return null

        return runCatching {
            getLocalAddrs().firstNotNullOfOrNull { addr ->
                val uid = cm.getConnectionOwnerUid(proto, InetSocketAddress(addr, flow.srcPort), remote)
                if (uid != Process.INVALID_UID) uid else null
            }
        }.getOrElse { e ->
            Log.d(TAG, "getConnectionOwnerUid unavailable: ${e.message}")
            null
        }
    }

    private fun resolveViaProc(srcPort: Int, protocol: Int): Int? {
        val paths = when (protocol) {
            6  -> listOf("/proc/net/tcp", "/proc/net/tcp6")
            17 -> listOf("/proc/net/udp", "/proc/net/udp6")
            else -> return null
        }
        val hexPort = "%04X".format(srcPort)
        for (path in paths) {
            val uid = runCatching {
                java.io.File(path).useLines { lines ->
                    lines.drop(1).firstNotNullOfOrNull { line ->
                        val cols = line.trim().split(Regex("\\s+"))
                        // формат: sl  local(IP:PORT)  remote  state  ...  uid  ...
                        val localPort = cols.getOrNull(1)?.substringAfter(":")
                        if (localPort.equals(hexPort, ignoreCase = true))
                            cols.getOrNull(7)?.toIntOrNull()
                        else null
                    }
                }
            }.getOrElse { e ->
                Log.d(TAG, "$path read failed: ${e.message}")
                null
            }
            if (uid != null) return uid
        }
        return null
    }

    private fun getAppName(uid: Int): String? = runCatching {
        val packages = pm.getPackagesForUid(uid) ?: return@runCatching null
        val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packages[0], PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packages[0], 0)
        }
        pm.getApplicationLabel(appInfo).toString()
    }.getOrElse { e ->
        Log.d(TAG, "getAppName($uid) failed: ${e.message}")
        null
    }

    private fun getLocalAddrs(): List<Inet4Address> {
        val now = System.currentTimeMillis()
        if (now - localAddrsFetchedAt < LOCAL_ADDRS_TTL_MS && localAddrs.isNotEmpty()) {
            return localAddrs
        }
        return runCatching {
            NetworkInterface.getNetworkInterfaces()
                ?.asSequence()
                ?.flatMap { it.inetAddresses.asSequence() }
                ?.filterIsInstance<Inet4Address>()
                ?.filter { !it.isLoopbackAddress }
                ?.toList() ?: emptyList()
        }.getOrDefault(emptyList()).also {
            localAddrs = it
            localAddrsFetchedAt = now
        }
    }
}
