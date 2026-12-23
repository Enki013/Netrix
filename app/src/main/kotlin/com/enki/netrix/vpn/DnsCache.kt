package com.enki.netrix.vpn

/**
 * In-memory DNS response cache keyed by wire-format query bytes excluding the
 * 2-byte transaction ID. Respects answer TTL clamped to [MIN_TTL_SECONDS]..[MAX_TTL_SECONDS].
 */
class DnsCache(
    private val maxEntries: Int = 512,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        private const val DNS_HEADER_SIZE = 12
        private const val MIN_TTL_SECONDS = 30L
        private const val MAX_TTL_SECONDS = 300L
        private const val DEFAULT_TTL_SECONDS = 60L
    }

    private class ByteArrayKey(val bytes: ByteArray) {
        private val hash: Int = bytes.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean {
            return other is ByteArrayKey && bytes.contentEquals(other.bytes)
        }
    }

    private data class CacheEntry(
        val response: ByteArray,
        val expiresAtMs: Long
    )

    private val entries = LinkedHashMap<ByteArrayKey, CacheEntry>(64, 0.75f, true)

    @Synchronized
    fun get(query: ByteArray): ByteArray? {
        if (query.size < DNS_HEADER_SIZE) return null
        val key = ByteArrayKey(query.copyOfRange(2, query.size))
        val entry = entries[key] ?: return null
        if (clockMs() >= entry.expiresAtMs) {
            entries.remove(key)
            return null
        }
        val reply = entry.response.copyOf()
        reply[0] = query[0]
        reply[1] = query[1]
        return reply
    }

    @Synchronized
    fun put(query: ByteArray, response: ByteArray) {
        if (query.size < DNS_HEADER_SIZE || response.size < DNS_HEADER_SIZE) return
        // Cache only NOERROR responses (RCODE == 0); never stick SERVFAIL/REFUSED.
        val rcode = response[3].toInt() and 0x0F
        if (rcode != 0) return

        val ttlSeconds = extractMinAnswerTtl(response)
            ?.coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
            ?: DEFAULT_TTL_SECONDS

        val now = clockMs()
        if (entries.size >= maxEntries) {
            evictExpiredOrOldest(now)
        }

        val key = ByteArrayKey(query.copyOfRange(2, query.size))
        entries[key] = CacheEntry(
            response = response.copyOf(),
            expiresAtMs = now + ttlSeconds * 1000L
        )
    }

    @Synchronized
    fun clear() {
        entries.clear()
    }

    private fun evictExpiredOrOldest(nowMs: Long) {
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val item = iterator.next()
            if (nowMs >= item.value.expiresAtMs) {
                iterator.remove()
            }
        }
        val overflow = entries.entries.iterator()
        while (entries.size >= maxEntries && overflow.hasNext()) {
            overflow.next()
            overflow.remove()
        }
    }

    private fun extractMinAnswerTtl(response: ByteArray): Long? {
        if (response.size < DNS_HEADER_SIZE) return null
        val qdCount = readUInt16(response, 4)
        val anCount = readUInt16(response, 6)
        if (anCount <= 0) return null

        var offset = DNS_HEADER_SIZE
        repeat(qdCount) {
            offset = skipDnsName(response, offset) ?: return null
            if (offset + 4 > response.size) return null
            offset += 4 // QTYPE + QCLASS
        }

        var minTtl: Long? = null
        repeat(anCount) {
            offset = skipDnsName(response, offset) ?: return minTtl
            // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
            if (offset + 10 > response.size) return minTtl
            val ttl = readUInt32(response, offset + 4)
            val rdLength = readUInt16(response, offset + 8)
            offset += 10 + rdLength
            if (offset > response.size) return minTtl
            minTtl = if (minTtl == null) ttl else minOf(minTtl!!, ttl)
        }
        return minTtl
    }

    private fun skipDnsName(data: ByteArray, startOffset: Int): Int? {
        var offset = startOffset
        var jumps = 0
        while (offset < data.size && jumps < 128) {
            val len = data[offset].toInt() and 0xFF
            when {
                len == 0 -> return offset + 1
                (len and 0xC0) == 0xC0 -> {
                    return if (offset + 2 <= data.size) offset + 2 else null
                }
                else -> {
                    offset += 1 + len
                    jumps++
                }
            }
        }
        return null
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt32(data: ByteArray, offset: Int): Long {
        return ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)
    }
}
