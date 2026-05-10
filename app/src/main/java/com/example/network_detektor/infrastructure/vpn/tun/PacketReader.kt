package com.example.network_detektor.infrastructure.vpn.tun

import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.IOException

class PacketReader(fd: FileDescriptor) {

    private val input = FileInputStream(fd)
    private val buffer = ByteArray(32767) // max MTU + запас

    fun read(): ByteArray? {
        return try {
            val length = input.read(buffer)

            when {
                length > 0 -> buffer.copyOf(length)
                length == 0 -> {
                    // Не должно случаться с FileInputStream, но на всякий случай
                    null
                }
                else -> {
                    // -1 означает конец потока (интерфейс закрыт)
                    null
                }
            }
        } catch (e: IOException) {
            // Перехватываем только IOException, не все Exception
            if (e.message?.contains("Interrupted system call") == true ||
                e.message?.contains("Try again") == true) {
                // Нефатальные ошибки — просто пробуем снова
                null
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
    }

    fun close() {
        try {
            input.close()
        } catch (e: Exception) {}
    }
}