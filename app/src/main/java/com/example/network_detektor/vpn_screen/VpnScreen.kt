package com.example.network_detektor.vpn_screen

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.network_detektor.infrastructure.vpn.analysis.AnomalyEvent
import com.example.network_detektor.vpn_screen.components.AnomalyCard
import com.example.network_detektor.vpn_screen.components.AnomalyDetailDialog
import com.example.network_detektor.vpn_screen.components.StatCard
import com.example.network_detektor.vpn_screen.components.StatusCard
import kotlinx.coroutines.delay

@Composable
fun VpnScreen(
    onStartClick: () -> Unit,
    onStopClick: () -> Unit,
    getPacketCount: () -> Long,
    getAnomalyCount: () -> Long,
    getRecentAnomalies: () -> List<AnomalyEvent>,
) {
    var isRunning by remember { mutableStateOf(false) }
    var packetCount by remember { mutableStateOf(0L) }
    var anomalyCount by remember { mutableStateOf(0L) }
    var recentAnomalies by remember { mutableStateOf<List<AnomalyEvent>>(emptyList()) }
    var selectedAnomaly by remember { mutableStateOf<AnomalyEvent?>(null) }

    selectedAnomaly?.let { event ->
        AnomalyDetailDialog(event = event, onDismiss = { selectedAnomaly = null })
    }

    LaunchedEffect(Unit) {
        recentAnomalies = getRecentAnomalies()
        anomalyCount = getAnomalyCount()
    }

    LaunchedEffect(isRunning) {
        while (isRunning) {
            packetCount = getPacketCount()
            anomalyCount = getAnomalyCount()
            recentAnomalies = getRecentAnomalies()
            delay(1000)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(horizontal = 16.dp)
            .padding(bottom = 16.dp)
    ) {
        Spacer(Modifier.height(16.dp))

        Text(
            text = "Network Detektor",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onBackground
        )

        Spacer(Modifier.height(12.dp))
        StatusCard(isRunning = isRunning)

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Пакетов",
                value = formatCount(packetCount),
                valueColor = MaterialTheme.colorScheme.primary
            )
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Аномалий",
                value = anomalyCount.toString(),
                valueColor = if (anomalyCount > 0) MaterialTheme.colorScheme.error
                             else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (recentAnomalies.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = "Последние аномалии (${recentAnomalies.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(Modifier.height(8.dp))
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                items(recentAnomalies, key = { "${it.timestampMs}_${it.flow.srcPort}_${it.type}" }) { event ->
                    AnomalyCard(event = event, onClick = { selectedAnomaly = event })
                }
            }
        } else {
            Spacer(Modifier.weight(1f))
        }

        Spacer(Modifier.height(12.dp))
        Button(
            onClick = {
                if (isRunning) {
                    isRunning = false
                    packetCount = 0
                    onStopClick()
                } else {
                    isRunning = true
                    onStartClick()
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (isRunning) MaterialTheme.colorScheme.error
                                 else MaterialTheme.colorScheme.primary
            ),
            shape = RoundedCornerShape(14.dp)
        ) {
            Text(
                text = if (isRunning) "СТОП" else "ЗАПУСТИТЬ",
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp
            )
        }
    }
}

private fun formatCount(count: Long): String = when {
    count >= 1_000_000 -> "${"%.1f".format(count / 1_000_000.0)}M"
    count >= 1_000     -> "${"%.1f".format(count / 1_000.0)}K"
    else               -> count.toString()
}
