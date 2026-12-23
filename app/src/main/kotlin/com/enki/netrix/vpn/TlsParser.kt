package com.enki.netrix.vpn

/**
 * TLS ClientHello parsing and TLS record-layer splitting utilities.
 * Pure Kotlin (no Android framework dependencies) for direct JVM unit testing.
 */
object TlsParser {

    private const val CONTENT_TYPE_HANDSHAKE = 0x16
    private const val TLS_VERSION_MAJOR = 0x03
    private const val HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
    private const val EXT_SERVER_NAME = 0x0000
    private const val SNI_HOST_NAME_TYPE = 0x00
    private const val RECORD_HEADER_SIZE = 5
    private const val MAX_TLS_RECORD_PAYLOAD = 16384

    data class SniLocation(
        val hostname: String,
        val startOffset: Int,
        val length: Int
    )

    fun isTlsClientHello(data: ByteArray): Boolean {
        if (data.size < 6) return false
        return (data[0].toInt() and 0xFF) == CONTENT_TYPE_HANDSHAKE &&
            (data[1].toInt() and 0xFF) == TLS_VERSION_MAJOR &&
            (data[5].toInt() and 0xFF) == HANDSHAKE_TYPE_CLIENT_HELLO
    }

    /**
     * Returns the full expected byte length (5-byte header + record payload) of the
     * first TLS Handshake record, or null if the buffer does not start with a valid
     * TLS Handshake record header.
     */
    fun getTlsRecordTotalLength(data: ByteArray): Int? {
        if (data.size < RECORD_HEADER_SIZE) return null
        if ((data[0].toInt() and 0xFF) != CONTENT_TYPE_HANDSHAKE) return null
        if ((data[1].toInt() and 0xFF) != TLS_VERSION_MAJOR) return null
        val recordLen = readUInt16(data, 3)
        if (recordLen !in 4..MAX_TLS_RECORD_PAYLOAD) return null
        return RECORD_HEADER_SIZE + recordLen
    }

    /**
     * Finds the SNI hostname and its exact byte offset within a TLS ClientHello packet.
     * Supports large Post-Quantum ClientHellos where key_share precedes server_name.
     */
    fun findSni(data: ByteArray): SniLocation? {
        if (!isTlsClientHello(data) || data.size < 44) return null

        // 5B record header + 4B handshake header + 2B legacy_version + 32B random
        var pos = 43

        // Session ID
        if (pos >= data.size) return null
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen

        // Cipher suites
        if (pos + 2 > data.size) return null
        val cipherSuitesLen = readUInt16(data, pos)
        pos += 2 + cipherSuitesLen

        // Compression methods
        if (pos >= data.size) return null
        val compressionLen = data[pos].toInt() and 0xFF
        pos += 1 + compressionLen

        // Extensions block
        if (pos + 2 > data.size) return null
        val extTotalLen = readUInt16(data, pos)
        pos += 2
        val extEnd = minOf(pos + extTotalLen, data.size)

        while (pos + 4 <= extEnd) {
            val extType = readUInt16(data, pos)
            val extLen = readUInt16(data, pos + 2)
            val extDataStart = pos + 4
            if (extDataStart + extLen > extEnd) break

            if (extType == EXT_SERVER_NAME && extLen >= 5) {
                val listLen = readUInt16(data, extDataStart)
                var entryPos = extDataStart + 2
                val listEnd = minOf(entryPos + listLen, extDataStart + extLen)

                while (entryPos + 3 <= listEnd) {
                    val nameType = data[entryPos].toInt() and 0xFF
                    val nameLen = readUInt16(data, entryPos + 1)
                    val hostStart = entryPos + 3
                    if (hostStart + nameLen > listEnd || hostStart + nameLen > data.size) break

                    if (nameType == SNI_HOST_NAME_TYPE && nameLen > 0) {
                        val hostname = String(data, hostStart, nameLen, Charsets.US_ASCII)
                        return SniLocation(hostname, hostStart, nameLen)
                    }
                    entryPos = hostStart + nameLen
                }
            }

            pos = extDataStart + extLen
        }

        return null
    }

    /**
     * Splits a complete TLS Handshake record into two valid TLS Handshake records at
     * [splitOffset] (byte index within [data]). Any trailing bytes past the first
     * record are preserved at the end of the second record.
     *
     * Returns null if the first record is incomplete or [splitOffset] is out of bounds.
     */
    fun splitTlsRecord(data: ByteArray, splitOffset: Int): Pair<ByteArray, ByteArray>? {
        if (data.size < 7) return null
        if ((data[0].toInt() and 0xFF) != CONTENT_TYPE_HANDSHAKE) return null
        if ((data[1].toInt() and 0xFF) != TLS_VERSION_MAJOR) return null

        val recordLen = readUInt16(data, 3)
        val recordEnd = RECORD_HEADER_SIZE + recordLen
        if (recordLen < 2 || recordEnd > data.size) return null
        if (splitOffset !in (RECORD_HEADER_SIZE + 1) until recordEnd) return null

        val part1PayloadLen = splitOffset - RECORD_HEADER_SIZE
        val part2PayloadLen = recordEnd - splitOffset
        val trailingLen = data.size - recordEnd

        val versionMajor = data[1]
        val versionMinor = data[2]

        val record1 = ByteArray(RECORD_HEADER_SIZE + part1PayloadLen)
        record1[0] = CONTENT_TYPE_HANDSHAKE.toByte()
        record1[1] = versionMajor
        record1[2] = versionMinor
        record1[3] = ((part1PayloadLen ushr 8) and 0xFF).toByte()
        record1[4] = (part1PayloadLen and 0xFF).toByte()
        System.arraycopy(data, RECORD_HEADER_SIZE, record1, RECORD_HEADER_SIZE, part1PayloadLen)

        val record2 = ByteArray(RECORD_HEADER_SIZE + part2PayloadLen + trailingLen)
        record2[0] = CONTENT_TYPE_HANDSHAKE.toByte()
        record2[1] = versionMajor
        record2[2] = versionMinor
        record2[3] = ((part2PayloadLen ushr 8) and 0xFF).toByte()
        record2[4] = (part2PayloadLen and 0xFF).toByte()
        System.arraycopy(data, splitOffset, record2, RECORD_HEADER_SIZE, part2PayloadLen)
        if (trailingLen > 0) {
            System.arraycopy(data, recordEnd, record2, RECORD_HEADER_SIZE + part2PayloadLen, trailingLen)
        }

        return record1 to record2
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }
}
