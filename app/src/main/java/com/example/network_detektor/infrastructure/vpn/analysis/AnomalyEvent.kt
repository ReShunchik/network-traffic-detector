package com.example.network_detektor.infrastructure.vpn.analysis

enum class AnomalyType(val description: String) {
    SYN_FLOOD("Аномально высокое соотношение SYN/ACK — возможен flood или stealth scan"),
    C2_BEACON("Подозрительно регулярные интервалы между пакетами — возможен C2 beacon"),
    TRAFFIC_SPIKE("Резкий всплеск объёма трафика"),
    PACKET_FLOOD("Аномально высокая частота пакетов"),
    EMPTY_PACKET_FLOOD("Большинство пакетов без полезной нагрузки"),
    UNUSUAL_PACKET_SIZE("Необычный средний размер пакетов"),
    AE_ANOMALY("Автоэнкодер: высокая ошибка реконструкции — аномальный паттерн трафика"),
}

enum class AnomalySeverity { LOW, MEDIUM, HIGH }

data class AnomalyEvent(
    val type: AnomalyType,
    val severity: AnomalySeverity,
    val flow: FlowKey,
    val timestampMs: Long,
    val metricName: String,
    val metricValue: Float,
    val baselineMean: Float,
    val zScore: Float,
    val appName: String? = null,
    val hostname: String? = null,
) {
    override fun toString(): String {
        val app  = if (appName  != null) " [$appName]"  else ""
        val host = if (hostname != null) " ($hostname)" else ""
        return "[$severity] $type$app$host | $flow | " +
               "$metricName=${"%.2f".format(metricValue)} " +
               "(baseline=${"%.2f".format(baselineMean)}, z=${"%.1f".format(zScore)})"
    }
}
