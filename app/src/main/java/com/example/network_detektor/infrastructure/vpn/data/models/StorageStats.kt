package com.example.network_detektor.infrastructure.vpn.data.models

data class StorageStats(
    val fileCount: Int,
    val totalSizeBytes: Long,
    val totalPackets: Long,
    val storagePath: String
)