package com.enki.netrix.vpn

import java.io.OutputStream
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TunWriterTest {

    @Test
    fun writeControlReliableDeliversRstAfterCongestionInOrder() {
        val gate = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        val written = Collections.synchronizedList(mutableListOf<Int>())
        val allDone = CountDownLatch(4)

        val stream = object : OutputStream() {
            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                val id = b[off].toInt() and 0xFF
                if (id == 1) {
                    firstStarted.countDown()
                    gate.await(5, TimeUnit.SECONDS)
                }
                written.add(id)
                allDone.countDown()
            }
        }

        val writer = TunWriter(
            output = stream,
            queueCapacity = 2,
            maxDeferredControlPackets = 4
        )
        try {
            assertTrue(writer.write(byteArrayOf(1)))
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            assertTrue(writer.write(byteArrayOf(2)))
            assertTrue(writer.write(byteArrayOf(3)))
            // Queue is now full while write(1) is blocked. Reliable control packet must be retained.
            assertTrue(writer.writeControlReliable(byteArrayOf(99)))

            gate.countDown()
            assertTrue(allDone.await(5, TimeUnit.SECONDS))
            assertEquals(listOf(1, 2, 3, 99), written)
        } finally {
            writer.stop()
        }
    }

    @Test
    fun reserveAndCommitPreserveOrderingAndStopUnblocksWaiters() {
        val gate = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        val written = Collections.synchronizedList(mutableListOf<Int>())
        val allDone = CountDownLatch(2)

        val stream = object : OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) {
                val id = b[off].toInt() and 0xFF
                if (id == 10) {
                    firstStarted.countDown()
                    gate.await(5, TimeUnit.SECONDS)
                }
                written.add(id)
                allDone.countDown()
            }
        }

        val writer = TunWriter(output = stream, queueCapacity = 1)
        try {
            val r1 = writer.reserve(1000L)
            assertTrue(r1 != null && r1.commit(byteArrayOf(10)))
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))

            val r2 = writer.reserve(1000L)
            assertTrue(r2 != null && r2.commit(byteArrayOf(20)))

            val blockedResult = AtomicReference<TunWriter.Reservation?>(null)
            val waiterDone = CountDownLatch(1)
            val waiter = Thread {
                blockedResult.set(writer.reserve(5000L))
                waiterDone.countDown()
            }
            waiter.start()
            Thread.sleep(50)
            writer.stop()

            assertTrue(waiterDone.await(5, TimeUnit.SECONDS))
            assertNull(blockedResult.get())
            gate.countDown()
        } finally {
            writer.stop()
        }
    }
}
