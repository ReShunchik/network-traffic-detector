package com.example.network_detektor.infrastructure.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.Service.STOP_FOREGROUND_REMOVE
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.util.Log
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.vpn_screen.MainActivity

class VpnNotificationManager(private val service: Service) {

    companion object {
        private const val CHANNEL_ID = "vpn_channel"
        private const val CHANNEL_ID_ALERTS = "vpn_alerts"
        private const val CHANNEL_NAME = "VPN Status"
        private const val CHANNEL_NAME_ALERTS = "Anomaly Alerts"
        private const val NOTIFICATION_ID = 1
        private const val NOTIFICATION_ID_ALERT = 2
        private const val TAG = "VpnNotification"
    }

    private val notificationManager =
        service.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    fun show() {
        createChannels()
        try {
            val notification = buildRunningNotification(0L, 0L)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                // API 34+: тип должен точно совпадать с foregroundServiceType в манифесте
                service.startForeground(
                    NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                // API 29–33: тип не проверяется строго, не передаём чтобы избежать несовпадения
                service.startForeground(NOTIFICATION_ID, notification)
            }
            Log.d(TAG, "Foreground notification shown")
        } catch (e: Exception) {
            Log.e(TAG, "Error showing notification", e)
        }
    }

    fun update(packetCount: Long, anomalyCount: Long) {
        try {
            notificationManager.notify(NOTIFICATION_ID, buildRunningNotification(packetCount, anomalyCount))
        } catch (e: Exception) {
            Log.e(TAG, "Error updating notification", e)
        }
    }

    fun showAnomalyAlert(event: AnomalyEvent) {
        try {
            val pendingIntent = PendingIntent.getActivity(
                service, 0,
                Intent(service, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val title = if (event.appName != null)
                "${event.appName}: ${event.type.name.replace("_", " ")}"
            else
                "Аномалия: ${event.type.name.replace("_", " ")}"
            val notification = Notification.Builder(service, CHANNEL_ID_ALERTS)
                .setContentTitle(title)
                .setContentText(event.type.description)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)
                .build()
            notificationManager.notify(NOTIFICATION_ID_ALERT, notification)
        } catch (e: Exception) {
            Log.e(TAG, "Error showing alert", e)
        }
    }

    fun hide() {
        try {
            service.stopForeground(STOP_FOREGROUND_REMOVE)
            Log.d(TAG, "Foreground notification removed")
        } catch (e: Exception) {
            Log.e(TAG, "Error hiding notification", e)
        }
    }

    private fun buildRunningNotification(packetCount: Long, anomalyCount: Long): Notification {
        val pendingIntent = PendingIntent.getActivity(
            service, 0,
            Intent(service, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val text = if (anomalyCount > 0)
            "Пакетов: $packetCount  •  Аномалий: $anomalyCount"
        else
            "Перехвачено пакетов: $packetCount"

        return Notification.Builder(service, CHANNEL_ID)
            .setContentTitle("Traffic Analyzer — мониторинг активен")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_manage)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    private fun createChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notificationManager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_LOW).apply {
                    description = "VPN connection status"
                    setShowBadge(false)
                }
            )
            notificationManager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID_ALERTS, CHANNEL_NAME_ALERTS, NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = "Network anomaly alerts"
                }
            )
        }
    }
}
