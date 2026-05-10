package com.example.network_detektor.vpn_screen

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import com.example.network_detektor.infrastructure.vpn.service.TrafficAnalyzerVpn

class MainActivity : ComponentActivity() {

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* продолжаем независимо от результата — foreground-уведомление покажется при следующем запуске */ }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) startVpnService()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestNotificationPermissionIfNeeded()

        setContent {
            MaterialTheme {
                VpnScreen(
                    onStartClick = { startVpn() },
                    onStopClick = { stopVpn() },
                    getPacketCount = { TrafficAnalyzerVpn.packetCount.get() },
                    getAnomalyCount = { TrafficAnalyzerVpn.anomalyCount.get() },
                    getRecentAnomalies = { TrafficAnalyzerVpn.recentAnomalies.toList() },
                )
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun startVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnPermissionLauncher.launch(intent) else startVpnService()
    }

    private fun startVpnService() {
        startService(Intent(this, TrafficAnalyzerVpn::class.java))
    }

    private fun stopVpn() {
        startService(Intent(this, TrafficAnalyzerVpn::class.java).apply { action = "STOP" })
    }
}
