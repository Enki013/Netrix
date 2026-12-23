package com.enki.netrix.vpn

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class DnsAndPacketTest {

    private fun buildDnsQuery(txId: Int, domain: String = "example.com"): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // A IN
        return out.toByteArray()
    }

    private fun buildDnsResponse(query: ByteArray, ttlSeconds: Int, rcode: Int = 0): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt() and 0xFF)
        out.write(query[1].toInt() and 0xFF)
        out.write(0x81)
        out.write(0x80 or (rcode and 0x0F))
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        out.write(query, 12, query.size - 12)
        // Pointer to question name at offset 12
        out.write(byteArrayOf(0xC0.toByte(), 0x0C))
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // A IN
        out.write((ttlSeconds ushr 24) and 0xFF)
        out.write((ttlSeconds ushr 16) and 0xFF)
        out.write((ttlSeconds ushr 8) and 0xFF)
        out.write(ttlSeconds and 0xFF)
        out.write(byteArrayOf(0x00, 0x04, 1, 2, 3, 4))
        return out.toByteArray()
    }

    private fun verifyOnesComplementZero(data: ByteArray, offset: Int, length: Int, initialSum: Long = 0L): Int {
        var sum = initialSum
        val end = offset + length
        var i = offset
        while (i < end - 1) {
            sum += (((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        while (sum shr 16 > 0L) sum = (sum and 0xFFFFL) + (sum shr 16)
        return (sum.inv() and 0xFFFFL).toInt()
    }

    @Test
    fun dnsCachePatchesTxIdRespectsTtlAndSkipsErrors() {
        var now = 1_000_000L
        val cache = DnsCache(clockMs = { now })

        val q1 = buildDnsQuery(0x1234)
        val okResp = buildDnsResponse(q1, ttlSeconds = 45, rcode = 0)
        cache.put(q1, okResp)

        val q2 = buildDnsQuery(0xABCD)
        val hit = assertNotNull(cache.get(q2))
        assertEquals(0xAB.toByte(), hit[0])
        assertEquals(0xCD.toByte(), hit[1])

        now += 46_000L
        assertNull(cache.get(q2))

        val servFail = buildDnsResponse(q1, ttlSeconds = 120, rcode = 2)
        cache.put(q1, servFail)
        assertNull(cache.get(q2))
    }

    @Test
    fun dohParsesContentLengthChunkedAndRejectsNon200() {
        val body = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05)
        val fixed = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\n\r\n".toByteArray(Charsets.ISO_8859_1) + body
        assertContentEquals(body, DohClient.parseHttpResponse(ByteArrayInputStream(fixed)))

        val chunked = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
            "2;ext=1\r\n").toByteArray(Charsets.ISO_8859_1) +
            byteArrayOf(0x01, 0x02) +
            "\r\n3\r\n".toByteArray(Charsets.ISO_8859_1) +
            byteArrayOf(0x03, 0x04, 0x05) +
            "\r\n0\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        assertContentEquals(body, DohClient.parseHttpResponse(ByteArrayInputStream(chunked)))

        val notFound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        assertNull(DohClient.parseHttpResponse(ByteArrayInputStream(notFound)))

        val spoofedStatus = "HTTP/1.1 2001 Weird\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        assertNull(DohClient.parseHttpResponse(ByteArrayInputStream(spoofedStatus)))
    }

    @Test
    fun buildTcpPacketWithMssHasValidHeaderAndChecksums() {
        val src = InetAddress.getByAddress(byteArrayOf(10, 8, 0, 2))
        val dst = InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1))
        val buf = PacketBuilder.buildTcpPacket(
            srcIp = src,
            dstIp = dst,
            srcPort = 443,
            dstPort = 54321,
            seqNum = 1000L,
            ackNum = 2000L,
            flags = Packet.TCP_SYN or Packet.TCP_ACK,
            mss = 1400
        )
        val raw = ByteArray(buf.remaining()).also { buf.get(it) }
        assertEquals(44, raw.size)
        assertEquals(0x60.toByte(), raw[32]) // data offset = 6 * 4 = 24 bytes
        assertEquals(0x02.toByte(), raw[40]) // MSS kind
        assertEquals(0x04.toByte(), raw[41]) // MSS length
        assertEquals(0x05.toByte(), raw[42]) // 1400 = 0x0578
        assertEquals(0x78.toByte(), raw[43])

        assertEquals(0, verifyOnesComplementZero(raw, 0, 20))
        val tcpLen = 24
        val pseudoSum =
            (((10 shl 8) or 8) + ((0 shl 8) or 2) + ((1 shl 8) or 1) + ((1 shl 8) or 1) + Packet.PROTOCOL_TCP + tcpLen).toLong()
        assertEquals(0, verifyOnesComplementZero(raw, 20, tcpLen, pseudoSum))
    }

    @Test
    fun buildIcmpPortUnreachableProducesValidIpv4Icmp() {
        val src = InetAddress.getByAddress(byteArrayOf(10, 8, 0, 2))
        val dst = InetAddress.getByAddress(byteArrayOf(8, 8, 4, 4))
        val udpBuf = PacketBuilder.buildUdpPacket(src, dst, 50000, 443, byteArrayOf(1, 2, 3, 4))
        val udpBytes = ByteArray(udpBuf.remaining()).also { udpBuf.get(it) }

        val icmp = assertNotNull(PacketBuilder.buildIcmpPortUnreachable(udpBytes, udpBytes.size))
        assertEquals(20 + 8 + 28, icmp.size)
        assertEquals(1.toByte(), icmp[9])  // ICMP
        assertEquals(3.toByte(), icmp[20]) // Destination Unreachable
        assertEquals(3.toByte(), icmp[21]) // Port Unreachable
        assertContentEquals(byteArrayOf(8, 8, 4, 4), icmp.copyOfRange(12, 16))
        assertContentEquals(byteArrayOf(10, 8, 0, 2), icmp.copyOfRange(16, 20))
        assertEquals(0, verifyOnesComplementZero(icmp, 0, 20))
        assertEquals(0, verifyOnesComplementZero(icmp, 20, icmp.size - 20))

        // Must suppress replying to ICMP itself.
        assertNull(PacketBuilder.buildIcmpPortUnreachable(icmp, icmp.size))
    }

    @Test
    fun buildIpv6UnreachableProducesValidChecksumAndSuppressesLoops() {
        val ipv6 = ByteArray(60)
        val bb = ByteBuffer.wrap(ipv6).order(ByteOrder.BIG_ENDIAN)
        bb.put(0x60.toByte())
        bb.put(0); bb.putShort(0)
        bb.putShort(20) // payload len
        bb.put(6.toByte()) // TCP
        bb.put(64.toByte())
        // src: 2001:db8::1
        ipv6[8] = 0x20; ipv6[9] = 0x01; ipv6[10] = 0x0d; ipv6[11] = 0xb8.toByte(); ipv6[23] = 0x01
        // dst: 2606:4700:4700::1111
        ipv6[24] = 0x26; ipv6[25] = 0x06; ipv6[26] = 0x47; ipv6[27] = 0x00; ipv6[38] = 0x11; ipv6[39] = 0x11

        val reply = assertNotNull(PacketBuilder.buildIpv6Unreachable(ipv6, ipv6.size))
        assertEquals(6.toByte(), (reply[0].toInt() ushr 4).toByte())
        assertEquals(58.toByte(), reply[6])  // ICMPv6
        assertEquals(1.toByte(), reply[40])  // Destination Unreachable
        assertEquals(0.toByte(), reply[41])  // No route to destination
        assertContentEquals(ipv6.copyOfRange(24, 40), reply.copyOfRange(8, 24))
        assertContentEquals(ipv6.copyOfRange(8, 24), reply.copyOfRange(24, 40))

        val icmpLen = reply.size - 40
        var pseudo = 0L
        for (i in 8 until 40 step 2) {
            pseudo += (((reply[i].toInt() and 0xFF) shl 8) or (reply[i + 1].toInt() and 0xFF)).toLong()
        }
        pseudo += icmpLen.toLong() + 58L
        assertEquals(0, verifyOnesComplementZero(reply, 40, icmpLen, pseudo))

        // Suppress ICMPv6 input.
        assertNull(PacketBuilder.buildIpv6Unreachable(reply, reply.size))

        // Suppress multicast destination (ff02::1).
        val multicast = ipv6.copyOf().also { it[24] = 0xFF.toByte(); it[25] = 0x02; it[39] = 0x01 }
        assertNull(PacketBuilder.buildIpv6Unreachable(multicast, multicast.size))

        // Suppress unspecified source (::).
        val unspec = ipv6.copyOf().also { for (i in 8 until 24) it[i] = 0 }
        assertNull(PacketBuilder.buildIpv6Unreachable(unspec, unspec.size))
    }
}
