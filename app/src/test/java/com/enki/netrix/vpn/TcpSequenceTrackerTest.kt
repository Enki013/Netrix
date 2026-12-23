package com.enki.netrix.vpn

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TcpSequenceTrackerTest {

    @Test
    fun handlesInOrderAndSuppressesRetransmits() {
        val tracker = TcpSequenceTracker(initialClientSeq = 99L)
        assertEquals(100L, tracker.nextExpectedSeq)

        val first = tracker.onSegment(100L, "hello".toByteArray())
        assertEquals(1, first.size)
        assertContentEquals("hello".toByteArray(), first[0])
        assertEquals(105L, tracker.nextExpectedSeq)

        val dup = tracker.onSegment(100L, "hello".toByteArray())
        assertTrue(dup.isEmpty())
        assertEquals(105L, tracker.nextExpectedSeq)
    }

    @Test
    fun trimsPartialOverlap() {
        val tracker = TcpSequenceTracker(initialClientSeq = 99L)
        tracker.onSegment(100L, "hello".toByteArray())

        val overlap = tracker.onSegment(103L, "loworld".toByteArray())
        assertEquals(1, overlap.size)
        assertContentEquals("world".toByteArray(), overlap[0])
        assertEquals(110L, tracker.nextExpectedSeq)
    }

    @Test
    fun reassemblesOutOfOrderSegments() {
        val tracker = TcpSequenceTracker(initialClientSeq = 0L)

        assertTrue(tracker.onSegment(6L, " world".toByteArray()).isEmpty())
        assertEquals(1L, tracker.nextExpectedSeq)

        val ready = tracker.onSegment(1L, "hello ".toByteArray())
        assertEquals(2, ready.size)
        assertContentEquals("hello ".toByteArray(), ready[0])
        assertContentEquals("world".toByteArray(), ready[1])
        assertEquals(12L, tracker.nextExpectedSeq)
    }

    @Test
    fun handles32BitSequenceWraparound() {
        val tracker = TcpSequenceTracker(initialClientSeq = 0xFFFFFFEFL)
        assertEquals(0xFFFFFFF0L, tracker.nextExpectedSeq)

        val payload = ByteArray(32) { it.toByte() }
        val chunks = tracker.onSegment(0xFFFFFFF0L, payload)
        assertEquals(1, chunks.size)
        assertContentEquals(payload, chunks[0])
        assertEquals(0x00000010L, tracker.nextExpectedSeq)

        // Retransmit across wraparound must still be ignored.
        assertTrue(tracker.onSegment(0xFFFFFFF0L, payload).isEmpty())
    }

    @Test
    fun handlesInOrderAndPendingFin() {
        val tracker = TcpSequenceTracker(initialClientSeq = 9L)
        assertFalse(tracker.onFin(15L))
        assertEquals(10L, tracker.nextExpectedSeq)

        tracker.onSegment(10L, "12345".toByteArray())
        assertEquals(15L, tracker.nextExpectedSeq)
        assertTrue(tracker.consumePendingFinIfReady())
        assertEquals(16L, tracker.nextExpectedSeq)
        assertFalse(tracker.consumePendingFinIfReady())
    }
}
