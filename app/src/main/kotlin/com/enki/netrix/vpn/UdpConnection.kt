package com.enki.netrix.vpn

import android.net.VpnService
import com.enki.netrix.data.DpiSettings
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class UdpConnection(
    private val vpnService: VpnService,
    private val tunWriter: TunWriter,
    initialSettings: DpiSettings
) {
    companion object {
        private const val TIMEOUT = 30000
        private const val DNS_UDP_TIMEOUT = 4000
        private const val MAX_PACKET_SIZE = 4096
        private const val QUIC_LOG_INTERVAL_MS = 3000L
    }

    @Volatile
    private var settings: DpiSettings = initialSettings

    private val dnsCache = DnsCache()
    private val sessions = ConcurrentHashMap<String, UdpSession>()
    private val executor: ExecutorService = Executors.newCachedThreadPool()
    private val bytesIn = AtomicLong(0)
    private val bytesOut = AtomicLong(0)
    private val lastQuicLogMs = AtomicLong(0L)

    @Volatile
    private var isRunning = true

    fun updateSettings(newSettings: DpiSettings) {
        val prev = settings
        settings = newSettings
        if (prev.useDoh != newSettings.useDoh ||
            prev.customDnsEnabled != newSettings.customDnsEnabled ||
            prev.customDns != newSettings.customDns
        ) {
            dnsCache.clear()
        }
        LogManager.i("UDP settings updated")
    }

    data class UdpSession(
        val key: String,
        val socket: DatagramSocket,
        val srcIp: InetAddress,
        val srcPort: Int,
        val dstIp: InetAddress,
        val dstPort: Int,
        @Volatile var lastActivity: Long = System.currentTimeMillis()
    )

    fun processPacket(packet: Packet) {
        if (!isRunning) return
        val payload = packet.getPayload()
        if (payload.isEmpty()) return

        // Reject QUIC (UDP/443) with ICMP Port Unreachable for fast fallback to TCP/TLS.
        if (settings.blockQuic && packet.destinationPort == 443) {
            val now = System.currentTimeMillis()
            val prev = lastQuicLogMs.get()
            if (now - prev >= QUIC_LOG_INTERVAL_MS && lastQuicLogMs.compareAndSet(prev, now)) {
                LogManager.w("QUIC Packet Blocked (UDP 443) -> ${packet.destinationAddress.hostAddress}")
            }
            val raw = packet.getRawData()
            PacketBuilder.buildIcmpPortUnreachable(raw, raw.size)?.let { icmp ->
                tunWriter.write(icmp)
            }
            return
        }

        // Handle DNS queries with TTL cache + DoH (with protected UDP fallback).
        if (packet.destinationPort == 53) {
            handleDnsQuery(packet, payload)
            return
        }

        // Forward general UDP traffic (VoIP, Discord voice, games, NTP).
        try {
            val key = packet.connectionKey
            val session = sessions.getOrPut(key) { createSession(packet) }
            session.lastActivity = System.currentTimeMillis()

            val destPacket = DatagramPacket(payload, payload.size, packet.destinationAddress, packet.destinationPort)
            session.socket.send(destPacket)
            bytesOut.addAndGet(payload.size.toLong())
        } catch (e: Exception) {
            LogManager.e("UDP Error: ${e.message}")
        }
    }

    private fun handleDnsQuery(packet: Packet, payload: ByteArray) {
        val srcIp = packet.sourceAddress
        val dstIp = packet.destinationAddress
        val srcPort = packet.sourcePort
        val dstPort = packet.destinationPort

        val cached = dnsCache.get(payload)
        if (cached != null) {
            bytesOut.addAndGet(payload.size.toLong())
            bytesIn.addAndGet(cached.size.toLong())
            val reply = PacketBuilder.buildUdpPacket(
                srcIp = dstIp,
                dstIp = srcIp,
                srcPort = dstPort,
                dstPort = srcPort,
                payload = cached
            )
            tunWriter.write(bufferToByteArray(reply))
            return
        }

        val currentSettings = settings
        executor.submit {
            try {
                bytesOut.addAndGet(payload.size.toLong())

                var responseData: ByteArray? = null
                if (currentSettings.useDoh) {
                    val endpoints = DohClient.endpointsFor(
                        customDnsEnabled = currentSettings.customDnsEnabled,
                        customDns = currentSettings.customDns
                    )
                    responseData = DohClient.resolve(vpnService, payload, endpoints)
                }

                if (responseData == null) {
                    responseData = resolveViaUdpFallback(payload, dstIp, dstPort, currentSettings)
                }

                if (responseData != null && responseData.isNotEmpty() && isRunning) {
                    dnsCache.put(payload, responseData)
                    bytesIn.addAndGet(responseData.size.toLong())
                    val reply = PacketBuilder.buildUdpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        payload = responseData
                    )
                    tunWriter.write(bufferToByteArray(reply))
                }
            } catch (e: Exception) {
                LogManager.e("DNS Error: ${e.message}")
            }
        }
    }

    private fun resolveViaUdpFallback(
        query: ByteArray,
        originalDnsIp: InetAddress,
        dstPort: Int,
        currentSettings: DpiSettings
    ): ByteArray? {
        return try {
            DatagramSocket().use { socket ->
                if (!vpnService.protect(socket)) {
                    return null
                }
                socket.soTimeout = DNS_UDP_TIMEOUT
                val targetIp = if (currentSettings.customDnsEnabled) {
                    InetAddress.getByName(currentSettings.customDns)
                } else {
                    originalDnsIp
                }
                LogManager.i("DNS UDP Fallback -> ${targetIp.hostAddress}")
                socket.send(DatagramPacket(query, query.size, targetIp, dstPort))

                val buffer = ByteArray(MAX_PACKET_SIZE)
                val receivePacket = DatagramPacket(buffer, buffer.size)
                socket.receive(receivePacket)
                buffer.copyOf(receivePacket.length)
            }
        } catch (e: Exception) {
            LogManager.w("DNS UDP fallback failed: ${e.message}")
            null
        }
    }

    private fun createSession(packet: Packet): UdpSession {
        val socket = DatagramSocket()
        vpnService.protect(socket)
        socket.soTimeout = TIMEOUT

        val session = UdpSession(
            key = packet.connectionKey,
            socket = socket,
            srcIp = packet.sourceAddress,
            srcPort = packet.sourcePort,
            dstIp = packet.destinationAddress,
            dstPort = packet.destinationPort
        )
        startResponseListener(session)
        return session
    }

    private fun startResponseListener(session: UdpSession) {
        executor.submit {
            val buffer = ByteArray(MAX_PACKET_SIZE)
            val receivePacket = DatagramPacket(buffer, buffer.size)

            while (isRunning && sessions.containsKey(session.key)) {
                try {
                    session.socket.receive(receivePacket)
                    val data = receivePacket.data.copyOf(receivePacket.length)
                    bytesIn.addAndGet(data.size.toLong())
                    sendToClient(session, data)
                    session.lastActivity = System.currentTimeMillis()
                } catch (_: Exception) {
                    if (isRunning && sessions.containsKey(session.key)) {
                        val timeDiff = System.currentTimeMillis() - session.lastActivity
                        if (timeDiff > TIMEOUT) {
                            closeSession(session.key)
                            break
                        }
                    } else {
                        break
                    }
                }
            }
        }
    }

    private fun sendToClient(session: UdpSession, data: ByteArray) {
        val packet = PacketBuilder.buildUdpPacket(
            srcIp = session.dstIp,
            dstIp = session.srcIp,
            srcPort = session.dstPort,
            dstPort = session.srcPort,
            payload = data
        )
        tunWriter.write(bufferToByteArray(packet))
    }

    private fun bufferToByteArray(buffer: ByteBuffer): ByteArray {
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        return data
    }

    private fun closeSession(key: String) {
        sessions.remove(key)?.let { runCatching { it.socket.close() } }
    }

    fun getStats(): Pair<Long, Long> = bytesIn.get() to bytesOut.get()

    fun stop() {
        isRunning = false
        dnsCache.clear()
        executor.shutdownNow()
        sessions.keys.toList().forEach { closeSession(it) }
    }
}