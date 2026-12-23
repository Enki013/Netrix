package com.enki.netrix.vpn

import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Serializes all outbound IP packet writes to the TUN FileDescriptor on a single
 * dedicated daemon thread so TCP sessions, DNS handlers, and ICMP replies never
 * block each other or contend on a shared lock inside the packet reader thread.
 */
class TunWriter(private val output: FileOutputStream) {

    companion object {
        private const val QUEUE_CAPACITY = 4096
        private const val DROP_LOG_INTERVAL_MS = 2000L
        private val STOP_SENTINEL = ByteArray(0)
    }

    private val queue = LinkedBlockingQueue<ByteArray>(QUEUE_CAPACITY)
    private val running = AtomicBoolean(true)
    private val lastDropLogMs = AtomicLong(0L)
    private val writerThread: Thread

    init {
        writerThread = Thread({ runLoop() }, "Netrix-TunWriter").apply {
            isDaemon = true
            start()
        }
    }

    private fun runLoop() {
        while (running.get()) {
            try {
                val packet = queue.take()
                if (packet === STOP_SENTINEL) break
                if (packet.isEmpty()) continue
                output.write(packet)
            } catch (_: InterruptedException) {
                if (!running.get()) break
            } catch (e: IOException) {
                if (running.get()) {
                    LogManager.e("TUN Write Error: ${e.message}")
                }
                break
            } catch (e: Exception) {
                if (running.get()) {
                    LogManager.e("TUN Writer unexpected error: ${e.message}")
                }
            }
        }
    }

    fun write(packet: ByteArray): Boolean {
        if (!running.get() || packet.isEmpty()) return false
        val offered = queue.offer(packet)
        if (!offered) {
            val now = System.currentTimeMillis()
            val prev = lastDropLogMs.get()
            if (now - prev >= DROP_LOG_INTERVAL_MS && lastDropLogMs.compareAndSet(prev, now)) {
                LogManager.w("TUN write queue full, dropping packet")
            }
        }
        return offered
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        queue.clear()
        queue.offer(STOP_SENTINEL)
        writerThread.interrupt()
    }
}
