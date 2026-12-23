package com.enki.netrix.vpn

import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

class Packet(buffer: ByteBuffer) {
    
    companion object {
        const val IP4_HEADER_SIZE = 20
        const val TCP_HEADER_SIZE = 20
        const val UDP_HEADER_SIZE = 8
        
        const val PROTOCOL_ICMP = 1
        const val PROTOCOL_TCP = 6
        const val PROTOCOL_UDP = 17
        
        // TCP Flags
        const val TCP_FIN = 0x01
        const val TCP_SYN = 0x02
        const val TCP_RST = 0x04
        const val TCP_PSH = 0x08
        const val TCP_ACK = 0x10
        const val TCP_URG = 0x20
    }
    
    private val rawData: ByteArray
    
    // IP Header
    val version: Int
    val ipHeaderLength: Int
    val protocol: Int
    val totalLength: Int
    val identification: Int
    val ttl: Int
    val sourceAddress: InetAddress
    val destinationAddress: InetAddress
    
    // TCP/UDP Header
    val sourcePort: Int
    val destinationPort: Int
    
    // TCP Specific
    val tcpHeaderLength: Int
    val tcpFlags: Int
    val sequenceNumber: Long
    val acknowledgmentNumber: Long
    val windowSize: Int
    
    init {
        buffer.order(ByteOrder.BIG_ENDIAN)
        buffer.rewind()
        
        val length = buffer.remaining()
        rawData = ByteArray(length)
        buffer.get(rawData)
        buffer.rewind()
        
        // IP Header parsing
        if (length >= 20) {
            version = (rawData[0].toInt() shr 4) and 0x0F
            ipHeaderLength = (rawData[0].toInt() and 0x0F) * 4
            totalLength = ((rawData[2].toInt() and 0xFF) shl 8) or (rawData[3].toInt() and 0xFF)
            identification = ((rawData[4].toInt() and 0xFF) shl 8) or (rawData[5].toInt() and 0xFF)
            ttl = rawData[8].toInt() and 0xFF
            protocol = rawData[9].toInt() and 0xFF

            val srcAddr = ByteArray(4)
            val dstAddr = ByteArray(4)
            System.arraycopy(rawData, 12, srcAddr, 0, 4)
            System.arraycopy(rawData, 16, dstAddr, 0, 4)
            sourceAddress = InetAddress.getByAddress(srcAddr)
            destinationAddress = InetAddress.getByAddress(dstAddr)
        } else {
            version = 0
            ipHeaderLength = 0
            totalLength = 0
            identification = 0
            ttl = 0
            protocol = 0
            sourceAddress = InetAddress.getByAddress(ByteArray(4))
            destinationAddress = InetAddress.getByAddress(ByteArray(4))
        }

        val validIpv4 = version == 4 && ipHeaderLength in 20..rawData.size

        // Port parsing
        if (validIpv4 && rawData.size >= ipHeaderLength + 4) {
            sourcePort = ((rawData[ipHeaderLength].toInt() and 0xFF) shl 8) or
                (rawData[ipHeaderLength + 1].toInt() and 0xFF)
            destinationPort = ((rawData[ipHeaderLength + 2].toInt() and 0xFF) shl 8) or
                (rawData[ipHeaderLength + 3].toInt() and 0xFF)
        } else {
            sourcePort = 0
            destinationPort = 0
        }

        // TCP specific parsing
        if (validIpv4 && protocol == PROTOCOL_TCP && rawData.size >= ipHeaderLength + 20) {
            val parsedTcpHdrLen = ((rawData[ipHeaderLength + 12].toInt() shr 4) and 0x0F) * 4
            tcpHeaderLength = if (parsedTcpHdrLen in 20..(rawData.size - ipHeaderLength)) parsedTcpHdrLen else 0
            tcpFlags = rawData[ipHeaderLength + 13].toInt() and 0xFF

            sequenceNumber = (((rawData[ipHeaderLength + 4].toLong() and 0xFF) shl 24) or
                ((rawData[ipHeaderLength + 5].toLong() and 0xFF) shl 16) or
                ((rawData[ipHeaderLength + 6].toLong() and 0xFF) shl 8) or
                (rawData[ipHeaderLength + 7].toLong() and 0xFF))

            acknowledgmentNumber = (((rawData[ipHeaderLength + 8].toLong() and 0xFF) shl 24) or
                ((rawData[ipHeaderLength + 9].toLong() and 0xFF) shl 16) or
                ((rawData[ipHeaderLength + 10].toLong() and 0xFF) shl 8) or
                (rawData[ipHeaderLength + 11].toLong() and 0xFF))

            windowSize = ((rawData[ipHeaderLength + 14].toInt() and 0xFF) shl 8) or
                (rawData[ipHeaderLength + 15].toInt() and 0xFF)
        } else {
            tcpHeaderLength = 0
            tcpFlags = 0
            sequenceNumber = 0
            acknowledgmentNumber = 0
            windowSize = 0
        }
    }
    
    val isSyn: Boolean get() = (tcpFlags and TCP_SYN) != 0
    val isAck: Boolean get() = (tcpFlags and TCP_ACK) != 0
    val isFin: Boolean get() = (tcpFlags and TCP_FIN) != 0
    val isRst: Boolean get() = (tcpFlags and TCP_RST) != 0
    val isPsh: Boolean get() = (tcpFlags and TCP_PSH) != 0
    val isSynAck: Boolean get() = isSyn && isAck
    
    val payloadOffset: Int
        get() = when (protocol) {
            PROTOCOL_TCP -> ipHeaderLength + tcpHeaderLength
            PROTOCOL_UDP -> ipHeaderLength + UDP_HEADER_SIZE
            else -> ipHeaderLength
        }
    
    val payloadSize: Int
        get() {
            if (version != 4 || ipHeaderLength < 20) return 0
            if (protocol == PROTOCOL_TCP && tcpHeaderLength < 20) return 0
            return maxOf(0, totalLength - payloadOffset)
        }
    
    val hasPayload: Boolean get() = payloadSize > 0
    
    fun getPayload(): ByteArray {
        if (payloadSize <= 0 || payloadOffset >= rawData.size) return ByteArray(0)
        val size = minOf(payloadSize, rawData.size - payloadOffset)
        return rawData.copyOfRange(payloadOffset, payloadOffset + size)
    }
    
    fun getRawData(): ByteArray = rawData.copyOf()
    
    val connectionKey: String
        get() = "${sourceAddress.hostAddress}:$sourcePort->${destinationAddress.hostAddress}:$destinationPort"
    
    val reverseConnectionKey: String
        get() = "${destinationAddress.hostAddress}:$destinationPort->${sourceAddress.hostAddress}:$sourcePort"
    
    val isHttp: Boolean
        get() {
            if (protocol != PROTOCOL_TCP || !hasPayload) return false
            val payload = getPayload()
            if (payload.size < 4) return false
            val start = String(payload.copyOfRange(0, minOf(8, payload.size)), Charsets.US_ASCII)
            return start.startsWith("GET ") || start.startsWith("POST ") ||
                   start.startsWith("HEAD ") || start.startsWith("PUT ") ||
                   start.startsWith("DELETE ") || start.startsWith("OPTIONS ") ||
                   start.startsWith("CONNECT ") || start.startsWith("PATCH ")
        }
    
    val isHttps: Boolean
        get() = destinationPort == 443
    
    val isTlsClientHello: Boolean
        get() {
            if (protocol != PROTOCOL_TCP || !hasPayload) return false
            val payload = getPayload()
            // TLS Record: ContentType(1) + Version(2) + Length(2) + HandshakeType(1)
            // ClientHello: ContentType=0x16, HandshakeType=0x01
            return payload.size > 5 &&
                   payload[0] == 0x16.toByte() && // TLS Handshake
                   (payload[1] == 0x03.toByte()) && // TLS Version major
                   (payload[5] == 0x01.toByte()) // ClientHello
        }
    
    val isDns: Boolean
        get() = protocol == PROTOCOL_UDP && (destinationPort == 53 || sourcePort == 53)
}

object PacketBuilder {

    private const val PROTOCOL_ICMPV6 = 58
    private const val MAX_IPV6_ICMP_QUOTE = 1232

    fun buildTcpPacket(
        srcIp: InetAddress,
        dstIp: InetAddress,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        mss: Int? = null
    ): ByteBuffer {
        val ipHeaderLen = 20
        val tcpHeaderLen = if (mss != null) 24 else 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payload.size

        val buffer = ByteBuffer.allocate(totalLen)
        buffer.order(ByteOrder.BIG_ENDIAN)

        // === IP Header ===
        buffer.put((0x45).toByte())           // Version(4) + IHL(5)
        buffer.put(0.toByte())                 // TOS
        buffer.putShort(totalLen.toShort())   // Total Length
        buffer.putShort(0.toShort())           // Identification
        buffer.putShort(0x4000.toShort())     // Flags(DF) + Fragment Offset
        buffer.put(64.toByte())                // TTL
        buffer.put(Packet.PROTOCOL_TCP.toByte()) // Protocol
        buffer.putShort(0.toShort())           // Header Checksum (calculate later)
        buffer.put(srcIp.address)              // Source IP
        buffer.put(dstIp.address)              // Destination IP

        // === TCP Header ===
        buffer.putShort(srcPort.toShort())    // Source Port
        buffer.putShort(dstPort.toShort())    // Destination Port
        buffer.putInt(seqNum.toInt())          // Sequence Number
        buffer.putInt(ackNum.toInt())          // Acknowledgment Number
        buffer.put((if (mss != null) 0x60 else 0x50).toByte()) // Data Offset + Reserved
        buffer.put(flags.toByte())             // Flags
        buffer.putShort(windowSize.toShort()) // Window Size
        buffer.putShort(0.toShort())           // Checksum (calculate later)
        buffer.putShort(0.toShort())           // Urgent Pointer

        if (mss != null) {
            buffer.put(0x02.toByte()) // Kind: MSS
            buffer.put(0x04.toByte()) // Length: 4
            buffer.putShort(mss.coerceIn(536, 1460).toShort())
        }

        // === Payload ===
        if (payload.isNotEmpty()) {
            buffer.put(payload)
        }

        buffer.rewind()

        // Calculate checksums
        calculateIpChecksum(buffer)
        calculateTcpChecksum(buffer, srcIp, dstIp)

        buffer.rewind()
        return buffer
    }

    fun buildUdpPacket(
        srcIp: InetAddress,
        dstIp: InetAddress,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteBuffer {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + payload.size

        val buffer = ByteBuffer.allocate(totalLen)
        buffer.order(ByteOrder.BIG_ENDIAN)

        // === IP Header ===
        buffer.put((0x45).toByte())
        buffer.put(0.toByte())
        buffer.putShort(totalLen.toShort())
        buffer.putShort(0.toShort())
        buffer.putShort(0x4000.toShort())
        buffer.put(64.toByte())
        buffer.put(Packet.PROTOCOL_UDP.toByte())
        buffer.putShort(0.toShort())
        buffer.put(srcIp.address)
        buffer.put(dstIp.address)

        // === UDP Header ===
        buffer.putShort(srcPort.toShort())
        buffer.putShort(dstPort.toShort())
        buffer.putShort((udpHeaderLen + payload.size).toShort())
        buffer.putShort(0.toShort()) // Checksum optional for IPv4

        // === Payload ===
        buffer.put(payload)

        buffer.rewind()
        calculateIpChecksum(buffer)
        buffer.rewind()

        return buffer
    }

    /**
     * Builds an ICMPv4 Destination Unreachable / Port Unreachable (Type 3, Code 3)
     * packet so QUIC clients immediately fall back to TCP/TLS instead of timing out.
     */
    fun buildIcmpPortUnreachable(origPacket: ByteArray, origLen: Int): ByteArray? {
        if (origLen < 20 || origPacket.size < origLen) return null
        val version = (origPacket[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (origPacket[0].toInt() and 0x0F) * 4
        if (ihl < 20 || origLen < ihl + 8) return null

        val proto = origPacket[9].toInt() and 0xFF
        if (proto == Packet.PROTOCOL_ICMP) return null

        val quoteLen = minOf(ihl + 8, origLen)
        val icmpLen = 8 + quoteLen
        val totalLen = 20 + icmpLen

        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        // IPv4 header (swap source and destination)
        buf.put(0x45.toByte())
        buf.put(0.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0.toShort())
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(Packet.PROTOCOL_ICMP.toByte())
        buf.putShort(0.toShort())
        buf.put(origPacket, 16, 4) // src = original dst
        buf.put(origPacket, 12, 4) // dst = original src

        // ICMP header (Type 3, Code 3)
        buf.put(3.toByte())
        buf.put(3.toByte())
        buf.putShort(0.toShort())
        buf.putInt(0)
        buf.put(origPacket, 0, quoteLen)

        calculateIpChecksum(buf)
        val icmpChecksum = computeOnesComplementChecksum(out, 20, icmpLen)
        buf.putShort(22, icmpChecksum.toShort())

        return out
    }

    /**
     * Builds an ICMPv6 Destination Unreachable / No Route to Destination (Type 1, Code 0)
     * reply so dual-stack apps immediately fall back to IPv4 instead of leaking or stalling.
     * Follows RFC 4443 §2.4 suppression rules for ICMPv6, multicast, and unspecified source.
     */
    fun buildIpv6Unreachable(origPacket: ByteArray, origLen: Int): ByteArray? {
        if (origLen < 40 || origPacket.size < origLen) return null
        val version = (origPacket[0].toInt() ushr 4) and 0x0F
        if (version != 6) return null

        val nextHeader = origPacket[6].toInt() and 0xFF
        if (nextHeader == PROTOCOL_ICMPV6) return null
        if ((origPacket[24].toInt() and 0xFF) == 0xFF) return null

        var srcAllZero = true
        for (i in 8 until 24) {
            if (origPacket[i] != 0.toByte()) {
                srcAllZero = false
                break
            }
        }
        if (srcAllZero) return null

        val quoteLen = minOf(origLen, MAX_IPV6_ICMP_QUOTE)
        val icmpLen = 8 + quoteLen
        val totalLen = 40 + icmpLen

        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        // IPv6 header (swap source and destination)
        buf.put(0x60.toByte())
        buf.put(0.toByte())
        buf.putShort(0.toShort())
        buf.putShort(icmpLen.toShort())
        buf.put(PROTOCOL_ICMPV6.toByte())
        buf.put(64.toByte())
        buf.put(origPacket, 24, 16) // src = original dst
        buf.put(origPacket, 8, 16)  // dst = original src

        // ICMPv6 header (Type 1, Code 0)
        buf.put(1.toByte())
        buf.put(0.toByte())
        buf.putShort(0.toShort())
        buf.putInt(0)
        buf.put(origPacket, 0, quoteLen)

        // RFC 4443 §2.3 pseudo-header + ICMPv6 message checksum
        var sum = 0L
        sum = addBytesToSum(sum, out, 8, 16)  // src IPv6
        sum = addBytesToSum(sum, out, 24, 16) // dst IPv6
        sum += ((icmpLen ushr 16) and 0xFFFF).toLong()
        sum += (icmpLen and 0xFFFF).toLong()
        sum += PROTOCOL_ICMPV6.toLong()
        sum = addBytesToSum(sum, out, 40, icmpLen)
        while (sum shr 16 > 0L) {
            sum = (sum and 0xFFFFL) + (sum shr 16)
        }
        val checksum = (sum.inv() and 0xFFFFL).toInt()
        buf.putShort(42, checksum.toShort())

        return out
    }

    private fun calculateIpChecksum(buffer: ByteBuffer) {
        buffer.putShort(10, 0) // Clear checksum

        var sum = 0L
        for (i in 0 until 20 step 2) {
            sum += (buffer.getShort(i).toLong() and 0xFFFF)
        }

        while (sum shr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }

        buffer.putShort(10, (sum.inv() and 0xFFFF).toShort())
    }

    private fun calculateTcpChecksum(buffer: ByteBuffer, srcIp: InetAddress, dstIp: InetAddress) {
        val ipHeaderLen = 20
        val tcpLength = buffer.capacity() - ipHeaderLen

        buffer.putShort(ipHeaderLen + 16, 0) // Clear TCP checksum

        var sum = 0L

        // Pseudo header
        val srcBytes = srcIp.address
        val dstBytes = dstIp.address
        sum += ((srcBytes[0].toInt() and 0xFF) shl 8) or (srcBytes[1].toInt() and 0xFF)
        sum += ((srcBytes[2].toInt() and 0xFF) shl 8) or (srcBytes[3].toInt() and 0xFF)
        sum += ((dstBytes[0].toInt() and 0xFF) shl 8) or (dstBytes[1].toInt() and 0xFF)
        sum += ((dstBytes[2].toInt() and 0xFF) shl 8) or (dstBytes[3].toInt() and 0xFF)
        sum += Packet.PROTOCOL_TCP
        sum += tcpLength

        // TCP Header + Data
        for (i in ipHeaderLen until buffer.capacity() step 2) {
            sum += if (i + 1 < buffer.capacity()) {
                buffer.getShort(i).toLong() and 0xFFFF
            } else {
                (buffer.get(i).toLong() and 0xFF) shl 8
            }
        }

        while (sum shr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }

        buffer.putShort(ipHeaderLen + 16, (sum.inv() and 0xFFFF).toShort())
    }

    private fun computeOnesComplementChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = addBytesToSum(0L, data, offset, length)
        while (sum shr 16 > 0L) {
            sum = (sum and 0xFFFFL) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun addBytesToSum(initialSum: Long, data: ByteArray, offset: Int, length: Int): Long {
        var sum = initialSum
        val end = offset + length
        var i = offset
        while (i < end - 1) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word.toLong()
            i += 2
        }
        if (i < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        return sum
    }
}