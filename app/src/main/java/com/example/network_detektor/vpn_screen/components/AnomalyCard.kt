package com.example.network_detektor.vpn_screen.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalySeverity
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyType
import java.text.SimpleDateFormat
import java.util.*

@Composable
fun AnomalyCard(event: AnomalyEvent, onClick: () -> Unit = {}) {
    val (severityColor, severityLabel) = when (event.severity) {
        AnomalySeverity.HIGH   -> Color(0xFFD32F2F) to "ВЫСОК"
        AnomalySeverity.MEDIUM -> Color(0xFFF57C00) to "СРЕДН"
        AnomalySeverity.LOW    -> Color(0xFFF9A825) to "НИЗК"
    }
    val typeName = when (event.type) {
        AnomalyType.SYN_FLOOD           -> "SYN Flood"
        AnomalyType.C2_BEACON           -> "C2 Beacon"
        AnomalyType.TRAFFIC_SPIKE       -> "Traffic Spike"
        AnomalyType.PACKET_FLOOD        -> "Packet Flood"
        AnomalyType.EMPTY_PACKET_FLOOD  -> "Empty Packets"
        AnomalyType.UNUSUAL_PACKET_SIZE -> "Unusual Size"
        AnomalyType.AE_ANOMALY          -> "AE Anomaly"
    }
    val timeStr = remember(event.timestampMs) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(event.timestampMs))
    }
    val service = portToServiceName(event.flow.dstPort, event.flow.protocol)
    val destination = buildString {
        if (event.hostname != null) {
            append(event.hostname)
            if (service != null) append(" · $service")
        } else {
            if (service != null) append("$service · ")
            append(event.flow.dstAddress)
            if (service == null) append(":${event.flow.dstPort}")
        }
    }

    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(4.dp),
                color = severityColor.copy(alpha = 0.15f)
            ) {
                Text(
                    text = severityLabel,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = severityColor
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = event.appName ?: destination,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = if (event.appName != null) "$typeName · $destination" else typeName,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(
                text = timeStr,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private fun portToServiceName(port: Int, protocol: Int): String? = when {
    port == 53                                -> "DNS"
    port == 80                               -> "HTTP"
    port == 443                              -> "HTTPS"
    port == 8080                             -> "HTTP"
    port == 8443                             -> "HTTPS"
    port == 22                               -> "SSH"
    port == 25 || port == 587 || port == 465 -> "Email (SMTP)"
    port == 143 || port == 993               -> "Email (IMAP)"
    port == 110 || port == 995               -> "Email (POP3)"
    port == 5228 && protocol == 17           -> "FCM (Google Push)"
    port == 5222                             -> "XMPP"
    port == 3478 || port == 3479             -> "STUN/WebRTC"
    port == 1194 && protocol == 17           -> "OpenVPN"
    port == 123  && protocol == 17           -> "NTP"
    else                                     -> null
}
