package com.example.network_detektor.infrastructure.vpn.tun

import android.util.Log
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException

class PacketWriter(fd: FileDescriptor) {

    private val output = FileOutputStream(fd)

    @Synchronized
    fun write(packet: ByteArray) {
        try {
            output.write(packet)
            output.flush()
        } catch (e: IOException) {
            if (e.message?.contains("Interrupted system call") != true &&
                e.message?.contains("Try again") != true) {
                Log.e("TUN", "Write error", e)
            }
        } catch (e: Exception) {
            Log.e("TUN", "Unexpected write error", e)
        }
    }

    fun close() {
        try {
            output.close()
        } catch (e: Exception) {
            Log.e("TUN", "Error closing writer", e)
        }
    }
}