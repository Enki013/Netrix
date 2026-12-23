package com.enki.netrix.vpn

/**
 * Tracks a single client-to-server TCP byte stream with 32-bit sequence wraparound
 * handling, duplicate retransmit suppression, partial overlap trimming, and bounded
 * out-of-order reassembly.
 */
class TcpSequenceTracker(initialClientSeq: Long = 0L) {

    companion object {
        private const val SEQ_MASK = 0xFFFFFFFFL
        private const val MAX_OUT_OF_ORDER_SEGMENTS = 16

        fun seqDiff(a: Long, b: Long): Int {
            return ((a - b) and SEQ_MASK).toInt()
        }
    }

    var nextExpectedSeq: Long = (initialClientSeq + 1L) and SEQ_MASK
        private set

    private val outOfOrder = HashMap<Long, ByteArray>()
    private var finConsumed = false
    private var pendingFinSeq: Long? = null

    fun initialize(initialClientSeq: Long) {
        nextExpectedSeq = (initialClientSeq + 1L) and SEQ_MASK
        outOfOrder.clear()
        finConsumed = false
        pendingFinSeq = null
    }

    /**
     * Accepts an incoming TCP segment and returns contiguous in-order payload chunks
     * ready to forward to the upstream socket. Returns an empty list for duplicates
     * or future out-of-order segments.
     */
    fun onSegment(seq: Long, payload: ByteArray): List<ByteArray> {
        if (payload.isEmpty()) return emptyList()

        val normSeq = seq and SEQ_MASK
        val payloadEnd = (normSeq + payload.size) and SEQ_MASK

        // Pure duplicate / retransmit already acknowledged.
        if (seqDiff(payloadEnd, nextExpectedSeq) <= 0) {
            return emptyList()
        }

        val startDiff = seqDiff(normSeq, nextExpectedSeq)
        if (startDiff > 0) {
            val existing = outOfOrder[normSeq]
            if (existing != null) {
                if (payload.size > existing.size) {
                    outOfOrder[normSeq] = payload.copyOf()
                }
            } else if (outOfOrder.size < MAX_OUT_OF_ORDER_SEGMENTS) {
                outOfOrder[normSeq] = payload.copyOf()
            }
            return emptyList()
        }

        val result = ArrayList<ByteArray>(2)
        val trim = -startDiff
        val contiguous = if (trim == 0) payload else payload.copyOfRange(trim, payload.size)
        result.add(contiguous)
        nextExpectedSeq = payloadEnd

        drainOutOfOrder(result)
        return result
    }

    /**
     * Records a client FIN at [seq]. Advances [nextExpectedSeq] by 1 and returns true
     * if the FIN is in sequence (or already reached); otherwise stores it as pending
     * and returns false.
     */
    fun onFin(seq: Long): Boolean {
        if (finConsumed) return true
        val normSeq = seq and SEQ_MASK
        if (seqDiff(normSeq, nextExpectedSeq) <= 0) {
            nextExpectedSeq = (nextExpectedSeq + 1L) and SEQ_MASK
            finConsumed = true
            pendingFinSeq = null
            return true
        }
        pendingFinSeq = normSeq
        return false
    }

    /**
     * Consumes a previously out-of-order FIN once [nextExpectedSeq] has caught up.
     */
    fun consumePendingFinIfReady(): Boolean {
        if (finConsumed) return false
        val finSeq = pendingFinSeq ?: return false
        return if (seqDiff(finSeq, nextExpectedSeq) <= 0) {
            nextExpectedSeq = (nextExpectedSeq + 1L) and SEQ_MASK
            finConsumed = true
            pendingFinSeq = null
            true
        } else {
            false
        }
    }

    private fun drainOutOfOrder(result: MutableList<ByteArray>) {
        while (outOfOrder.isNotEmpty()) {
            val readyKey = outOfOrder.keys
                .filter { seqDiff(it, nextExpectedSeq) <= 0 }
                .minByOrNull { seqDiff(it, nextExpectedSeq) }
                ?: break

            val buffered = outOfOrder.remove(readyKey) ?: break
            val bufferedEnd = (readyKey + buffered.size) and SEQ_MASK
            if (seqDiff(bufferedEnd, nextExpectedSeq) <= 0) {
                continue
            }

            val trim = -seqDiff(readyKey, nextExpectedSeq)
            val chunk = if (trim == 0) buffered else buffered.copyOfRange(trim, buffered.size)
            result.add(chunk)
            nextExpectedSeq = bufferedEnd
        }
    }
}
