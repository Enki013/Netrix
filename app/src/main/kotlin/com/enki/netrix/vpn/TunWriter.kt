package com.enki.netrix.vpn

import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Serializes all outbound IP packet writes to the TUN FileDescriptor on a single
 * dedicated daemon thread so TCP sessions, DNS handlers, and ICMP replies never
 * block each other or contend on a shared lock inside the packet reader thread.
 */
class TunWriter internal constructor(
    private val output: OutputStream,
    private val onFailure: ((Exception) -> Unit)? = null,
    private val queueCapacity: Int = DEFAULT_QUEUE_CAPACITY,
    private val maxDeferredControlPackets: Int = DEFAULT_MAX_DEFERRED_CONTROL_PACKETS
) {
    constructor(
        output: FileOutputStream,
        onFailure: ((Exception) -> Unit)? = null
    ) : this(output as OutputStream, onFailure, DEFAULT_QUEUE_CAPACITY, DEFAULT_MAX_DEFERRED_CONTROL_PACKETS)

    companion object {
        private const val DEFAULT_QUEUE_CAPACITY = 4096
        private const val DEFAULT_MAX_DEFERRED_CONTROL_PACKETS = 512
        private const val DROP_LOG_INTERVAL_MS = 2000L
        private val STOP_SENTINEL = ByteArray(0)
    }

    /**
     * A pre-reserved slot in the outbound queue. Callers acquire this outside
     * session locks so waiting for capacity never blocks packet handling, then
     * commit the packet and update sequence numbers atomically under session.lock.
     */
    class Reservation internal constructor(private val writer: TunWriter) : AutoCloseable {
        private var consumed = false

        fun commit(packet: ByteArray): Boolean {
            if (consumed) return false
            consumed = true
            return writer.commitReservation(packet)
        }

        override fun close() {
            if (!consumed) {
                consumed = true
                writer.releaseReservation()
            }
        }
    }

    private val queueLock = ReentrantLock()
    private val notEmpty = queueLock.newCondition()
    private val notFull = queueLock.newCondition()
    private val queue = ArrayDeque<ByteArray>()
    private val deferredControlPackets = ArrayDeque<ByteArray>()
    private var reservedSlots = 0

    private val running = AtomicBoolean(true)
    private val lastDropLogMs = AtomicLong(0L)
    private val writerThread: Thread

    init {
        writerThread = Thread({ runLoop() }, "Netrix-TunWriter").apply {
            isDaemon = true
            start()
        }
    }

    fun isRunning(): Boolean = running.get()

    private fun runLoop() {
        while (true) {
            val packet = queueLock.withLock {
                flushDeferredLocked()
                while (queue.isEmpty() && running.get()) {
                    try {
                        notEmpty.await()
                    } catch (_: InterruptedException) {
                        if (!running.get()) return@withLock STOP_SENTINEL
                    }
                    flushDeferredLocked()
                }
                if (!running.get()) {
                    STOP_SENTINEL
                } else {
                    val item = queue.removeFirst()
                    if (item !== STOP_SENTINEL) {
                        notFull.signal()
                    }
                    item
                }
            }
            if (packet === STOP_SENTINEL) break
            if (packet.isEmpty()) continue
            try {
                output.write(packet)
            } catch (e: IOException) {
                if (running.compareAndSet(true, false)) {
                    queueLock.withLock {
                        queue.clear()
                        deferredControlPackets.clear()
                        notEmpty.signalAll()
                        notFull.signalAll()
                    }
                    LogManager.e("TUN Write Error: ${e.message}")
                    onFailure?.invoke(e)
                }
                break
            } catch (e: Exception) {
                if (running.get()) {
                    LogManager.e("TUN Writer unexpected error: ${e.message}")
                }
            }
        }
    }

    private fun flushDeferredLocked() {
        while (deferredControlPackets.isNotEmpty() && queue.size + reservedSlots < queueCapacity) {
            queue.addLast(deferredControlPackets.removeFirst())
            notEmpty.signal()
        }
    }

    /**
     * Non-blocking enqueue for the TUN reader thread (ACKs, ICMP replies, DNS replies).
     */
    fun write(packet: ByteArray): Boolean {
        if (!running.get() || packet.isEmpty()) return false
        val accepted = queueLock.withLock {
            if (!running.get()) return false
            if (deferredControlPackets.isNotEmpty() || queue.size + reservedSlots >= queueCapacity) {
                false
            } else {
                queue.addLast(packet)
                notEmpty.signal()
                true
            }
        }
        if (!accepted && running.get()) {
            logDropThrottled()
        }
        return accepted
    }

    /**
     * Enqueues a terminal control packet (such as RST) at the tail of the stream,
     * preserving order behind previously queued payloads. If the queue is transiently
     * full while the writer remains healthy, the packet is retained in a bounded
     * deferred queue and flushed as soon as space opens up.
     */
    fun writeControlReliable(packet: ByteArray): Boolean {
        if (!running.get() || packet.isEmpty()) return false
        val accepted = queueLock.withLock {
            if (!running.get()) return false
            if (deferredControlPackets.isEmpty() && queue.size + reservedSlots < queueCapacity) {
                queue.addLast(packet)
                notEmpty.signal()
                true
            } else if (deferredControlPackets.size < maxDeferredControlPackets) {
                deferredControlPackets.addLast(packet)
                flushDeferredLocked()
                true
            } else {
                false
            }
        }
        if (!accepted && running.get()) {
            logDropThrottled()
        }
        return accepted
    }

    /**
     * Waits up to [timeoutMs] for one outbound queue slot without holding any
     * caller locks. The returned [Reservation] must be committed or closed.
     */
    fun reserve(timeoutMs: Long = 2000L): Reservation? {
        if (!running.get()) return null
        var remainingNs = TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(0L))
        return try {
            val reserved = queueLock.withLock {
                while (running.get() && (queue.size + reservedSlots >= queueCapacity)) {
                    if (remainingNs <= 0L) return@withLock false
                    remainingNs = notFull.awaitNanos(remainingNs)
                }
                if (!running.get()) return@withLock false
                reservedSlots++
                true
            }
            if (reserved) {
                Reservation(this)
            } else {
                if (running.get()) logDropThrottled()
                null
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        }
    }

    private fun commitReservation(packet: ByteArray): Boolean {
        return queueLock.withLock {
            reservedSlots = (reservedSlots - 1).coerceAtLeast(0)
            if (!running.get() || packet.isEmpty()) {
                notFull.signal()
                false
            } else {
                queue.addLast(packet)
                notEmpty.signal()
                true
            }
        }
    }

    private fun releaseReservation() {
        queueLock.withLock {
            reservedSlots = (reservedSlots - 1).coerceAtLeast(0)
            notFull.signal()
        }
    }

    /**
     * Bounded-wait enqueue for per-session reader threads so backpressure pauses
     * TCP delivery instead of creating unrecoverable sequence gaps.
     */
    fun writeBlocking(packet: ByteArray, timeoutMs: Long = 2000L): Boolean {
        if (!running.get() || packet.isEmpty()) return false
        val reservation = reserve(timeoutMs) ?: return false
        return reservation.use { it.commit(packet) }
    }

    private fun logDropThrottled() {
        val now = System.currentTimeMillis()
        val prev = lastDropLogMs.get()
        if (now - prev >= DROP_LOG_INTERVAL_MS && lastDropLogMs.compareAndSet(prev, now)) {
            LogManager.w("TUN write queue full, dropping packet")
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        queueLock.withLock {
            queue.clear()
            deferredControlPackets.clear()
            queue.addLast(STOP_SENTINEL)
            notEmpty.signalAll()
            notFull.signalAll()
        }
        writerThread.interrupt()
    }
}
