package com.enki.netrix.vpn

/**
 * In-memory DNS response cache keyed by resolver scope and wire-format query
 * bytes excluding the 2-byte transaction ID. Respects answer TTL up to
 * [MAX_TTL_SECONDS], skips zero-TTL responses, and ages cached TTLs on hits.
 */
class DnsCache(
    private val maxEntries: Int = 512,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        private const val DNS_HEADER_SIZE = 12
        private const val EDNS_OPT_TYPE = 41
        private const val MAX_TTL_SECONDS = 300L
        private const val DEFAULT_TTL_SECONDS = 60L

        /**
         * Validates that [response] matches [query]'s transaction ID, has the
         * DNS response (QR) flag set, and matches the first question (if any)
         * using case-insensitive domain label comparison.
         */
        fun matchesQueryResponse(query: ByteArray, response: ByteArray): Boolean {
            if (query.size < DNS_HEADER_SIZE || response.size < DNS_HEADER_SIZE) return false
            if (query[0] != response[0] || query[1] != response[1]) return false
            if ((response[2].toInt() and 0x80) == 0) return false

            val queryQdCount = readUInt16(query, 4)
            if (queryQdCount == 0) return true

            val respQdCount = readUInt16(response, 4)
            if (respQdCount == 0) return false

            val q = readNormalizedQuestion(query, DNS_HEADER_SIZE) ?: return false
            val r = readNormalizedQuestion(response, DNS_HEADER_SIZE) ?: return false
            return q.labels == r.labels && q.typeClass.contentEquals(r.typeClass)
        }

        private data class ParsedQuestion(
            val labels: List<String>,
            val typeClass: ByteArray
        )

        private fun readNormalizedQuestion(data: ByteArray, startOffset: Int): ParsedQuestion? {
            val labels = ArrayList<String>(4)
            var offset = startOffset
            var endOffset = -1
            var jumps = 0
            while (offset < data.size && jumps < 128) {
                val len = data[offset].toInt() and 0xFF
                when {
                    len == 0 -> {
                        if (endOffset < 0) endOffset = offset + 1
                        if (endOffset + 4 > data.size) return null
                        return ParsedQuestion(labels, data.copyOfRange(endOffset, endOffset + 4))
                    }
                    (len and 0xC0) == 0xC0 -> {
                        if (offset + 2 > data.size) return null
                        if (endOffset < 0) endOffset = offset + 2
                        val ptr = ((len and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                        if (ptr >= data.size) return null
                        offset = ptr
                        jumps++
                    }
                    (len and 0xC0) != 0 -> return null
                    else -> {
                        if (offset + 1 + len > data.size) return null
                        val sb = StringBuilder(len)
                        for (i in 0 until len) {
                            val b = data[offset + 1 + i].toInt() and 0xFF
                            sb.append(if (b in 'A'.code..'Z'.code) (b + 32).toChar() else b.toChar())
                        }
                        labels.add(sb.toString())
                        offset += 1 + len
                        jumps++
                    }
                }
            }
            return null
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
                    (len and 0xC0) != 0 -> return null
                    else -> {
                        offset += 1 + len
                        if (offset > data.size) return null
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

        private fun writeUInt32(data: ByteArray, offset: Int, value: Long) {
            data[offset] = ((value ushr 24) and 0xFF).toByte()
            data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
            data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
            data[offset + 3] = (value and 0xFF).toByte()
        }
    }

    private class CacheKey(val resolverScope: String, val queryBody: ByteArray) {
        private val hash: Int = 31 * resolverScope.hashCode() + queryBody.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean {
            return other is CacheKey &&
                resolverScope == other.resolverScope &&
                queryBody.contentEquals(other.queryBody)
        }
    }

    private data class CacheEntry(
        val response: ByteArray,
        val insertedAtMs: Long,
        val expiresAtMs: Long
    )

    private val entries = LinkedHashMap<CacheKey, CacheEntry>(64, 0.75f, true)

    @Synchronized
    fun get(query: ByteArray, resolverScope: String = ""): ByteArray? {
        if (query.size < DNS_HEADER_SIZE) return null
        val key = CacheKey(resolverScope, query.copyOfRange(2, query.size))
        val entry = entries[key] ?: return null
        val now = clockMs()
        if (now >= entry.expiresAtMs) {
            entries.remove(key)
            return null
        }
        val elapsedSeconds = ((now - entry.insertedAtMs) / 1000L).coerceAtLeast(0L)
        val reply = entry.response.copyOf()
        reply[0] = query[0]
        reply[1] = query[1]
        decrementRecordTtls(reply, elapsedSeconds)
        return reply
    }

    @Synchronized
    fun put(query: ByteArray, response: ByteArray, resolverScope: String = "") {
        if (query.size < DNS_HEADER_SIZE || response.size < DNS_HEADER_SIZE) return
        // Cache only NOERROR responses (RCODE == 0); never stick SERVFAIL/REFUSED.
        val rcode = response[3].toInt() and 0x0F
        if (rcode != 0) return

        val minAnswerTtl = extractMinAnswerTtl(response)
        if (minAnswerTtl == 0L) return
        val ttlSeconds = (minAnswerTtl ?: DEFAULT_TTL_SECONDS).coerceAtMost(MAX_TTL_SECONDS)

        val now = clockMs()
        if (entries.size >= maxEntries) {
            evictExpiredOrOldest(now)
        }

        val key = CacheKey(resolverScope, query.copyOfRange(2, query.size))
        entries[key] = CacheEntry(
            response = response.copyOf(),
            insertedAtMs = now,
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
            val rrType = readUInt16(response, offset)
            val ttl = readUInt32(response, offset + 4)
            val rdLength = readUInt16(response, offset + 8)
            offset += 10 + rdLength
            if (offset > response.size) return minTtl
            if (rrType != EDNS_OPT_TYPE) {
                minTtl = if (minTtl == null) ttl else minOf(minTtl!!, ttl)
            }
        }
        return minTtl
    }

    private fun decrementRecordTtls(response: ByteArray, elapsedSeconds: Long) {
        if (elapsedSeconds <= 0L || response.size < DNS_HEADER_SIZE) return
        val qdCount = readUInt16(response, 4)
        val totalRecords = readUInt16(response, 6) + readUInt16(response, 8) + readUInt16(response, 10)

        var offset = DNS_HEADER_SIZE
        repeat(qdCount) {
            offset = skipDnsName(response, offset) ?: return
            if (offset + 4 > response.size) return
            offset += 4
        }

        repeat(totalRecords) {
            offset = skipDnsName(response, offset) ?: return
            if (offset + 10 > response.size) return
            val rrType = readUInt16(response, offset)
            val ttlOffset = offset + 4
            val rdLength = readUInt16(response, offset + 8)
            val nextOffset = offset + 10 + rdLength
            if (nextOffset > response.size) return
            if (rrType != EDNS_OPT_TYPE) {
                val aged = (readUInt32(response, ttlOffset) - elapsedSeconds).coerceAtLeast(0L)
                writeUInt32(response, ttlOffset, aged)
            }
            offset = nextOffset
        }
    }
}
