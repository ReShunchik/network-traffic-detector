package com.example.network_detektor.vpn_screen.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalySeverity
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyType

@Composable
fun AnomalyDetailDialog(event: AnomalyEvent, onDismiss: () -> Unit) {
    val (severityColor, severityLabel) = when (event.severity) {
        AnomalySeverity.HIGH   -> Color(0xFFD32F2F) to "Высокая угроза"
        AnomalySeverity.MEDIUM -> Color(0xFFF57C00) to "Средняя угроза"
        AnomalySeverity.LOW    -> Color(0xFFF9A825) to "Низкая угроза"
    }
    val typeName = anomalyTypeName(event.type)

    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(20.dp),
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = typeName,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = severityLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = severityColor,
                    fontWeight = FontWeight.SemiBold
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                DialogSection(title = "Источник") {
                    if (event.appName != null) {
                        Text(event.appName, style = MaterialTheme.typography.bodyMedium)
                    }
                    if (event.hostname != null) {
                        Text(
                            text = event.hostname,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    if (event.appName == null && event.hostname == null) {
                        Text("Приложение не определено", style = MaterialTheme.typography.bodyMedium)
                    }
                    Text(
                        text = "${event.flow.srcAddress}:${event.flow.srcPort} → " +
                               "${event.flow.dstAddress}:${event.flow.dstPort}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                DialogSection(title = "Что произошло") {
                    Text(event.type.description, style = MaterialTheme.typography.bodyMedium)
                }

                if (event.metricName.isNotBlank() && event.baselineMean > 0f) {
                    DialogSection(title = "Метрика") {
                        Text(
                            text = "${event.metricName}: ${"%.2f".format(event.metricValue)} " +
                                   "(норма ≈ ${"%.2f".format(event.baselineMean)})",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                DialogSection(title = "Что делать") {
                    Text(anomalyRecommendation(event.type), style = MaterialTheme.typography.bodyMedium)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Понятно")
            }
        }
    )
}

@Composable
private fun DialogSection(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary
        )
        content()
    }
}

private fun anomalyTypeName(type: AnomalyType): String = when (type) {
    AnomalyType.SYN_FLOOD           -> "SYN Flood"
    AnomalyType.C2_BEACON           -> "C2 Beacon"
    AnomalyType.TRAFFIC_SPIKE       -> "Traffic Spike"
    AnomalyType.PACKET_FLOOD        -> "Packet Flood"
    AnomalyType.EMPTY_PACKET_FLOOD  -> "Empty Packets"
    AnomalyType.UNUSUAL_PACKET_SIZE -> "Unusual Packet Size"
    AnomalyType.AE_ANOMALY          -> "AE Anomaly"
}

private fun anomalyRecommendation(type: AnomalyType): String = when (type) {
    AnomalyType.SYN_FLOOD ->
        "Найдите приложение-источник и проверьте, зачем ему открывать столько соединений. " +
        "Если это незнакомое приложение — удалите его. " +
        "Это также может быть признаком сканирования вашей сети сторонними устройствами."

    AnomalyType.C2_BEACON ->
        "Очень регулярные интервалы между пакетами — характерный признак вредоносного ПО, " +
        "поддерживающего связь с командным сервером (C2). " +
        "Проверьте устройство антивирусом и немедленно удалите подозрительное приложение."

    AnomalyType.TRAFFIC_SPIKE ->
        "Резкий рост трафика может означать несанкционированную передачу данных с устройства. " +
        "Проверьте, какое приложение активно в данный момент. " +
        "Если передача данных неожиданная — временно отключите Wi-Fi и разберитесь с источником."

    AnomalyType.PACKET_FLOOD ->
        "Аномально высокая частота пакетов может указывать на DoS-атаку или агрессивное " +
        "сетевое сканирование. Найдите приложение-источник и ограничьте ему доступ к сети."

    AnomalyType.EMPTY_PACKET_FLOOD ->
        "Пакеты без полезной нагрузки используются для сканирования портов или " +
        "поддержания скрытых соединений в обход обнаружения. " +
        "Проверьте приложение-источник и рассмотрите его удаление."

    AnomalyType.UNUSUAL_PACKET_SIZE ->
        "Нетипичный размер пакетов может указывать на туннелирование данных, " +
        "обход сетевых фильтров или стеганографию. " +
        "Если источник — незнакомое приложение, удалите его."

    AnomalyType.AE_ANOMALY ->
        "Автоэнкодер обнаружил аномальный паттерн трафика с высокой ошибкой реконструкции. " +
        "Это может указывать на нетипичное поведение приложения или скрытую активность. " +
        "Если источник незнаком или поведение повторяется — проверьте приложение."
}
