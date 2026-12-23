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
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class UdpConnection(
    private val vpnService: VpnService,
    private val tunWriter: TunWriter,
    initialSettings: DpiSettings
) {
    companion object {
        private const val TIMEOUT = 30000
        private const val DNS_UDP_TIMEOUT = 4000
        private const val MAX_UDP_PACKET_SIZE = 65535
        private const val MAX_DNS_PACKET_SIZE = 4096
        private const val DNS_MAX_THREADS = 16
        private const val DNS_QUEUE_CAPACITY = 128
        private const val MAX_INFLIGHT_DNS_KEYS = 128
        private const val MAX_WAITERS_PER_DNS_KEY = 32
        private const val DNS_HEADER_SIZE = 12
        private const val QUIC_LOG_INTERVAL_MS = 3000L

        internal fun resolverScopeFor(currentSettings: DpiSettings, dstIp: InetAddress): String {
            return when {
                currentSettings.useDoh && currentSettings.customDnsEnabled -> "doh:${currentSettings.customDns.trim()}"
                currentSettings.useDoh -> "doh:default:${dstIp.hostAddress ?: ""}"
                currentSettings.customDnsEnabled -> "udp:${currentSettings.customDns.trim()}"
                else -> "udp:${dstIp.hostAddress ?: ""}"
            }
        }
    }

    private class InFlightDnsKey(
        val generation: Long,
        val resolverScope: String,
        val queryBody: ByteArray
    ) {
        private val hash: Int =
            (generation.hashCode() * 31 + resolverScope.hashCode()) * 31 + queryBody.contentHashCode()

        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean {
            return other is InFlightDnsKey &&
                generation == other.generation &&
                resolverScope == other.resolverScope &&
                queryBody.contentEquals(other.queryBody)
        }
    }

    private data class PendingDnsWaiter(
        val srcIp: InetAddress,
        val dstIp: InetAddress,
        val srcPort: Int,
        val dstPort: Int,
        val txId0: Byte,
        val txId1: Byte
    )

    @Volatile
    private var settings: DpiSettings = initialSettings

    private val dnsStateLock = Any()
    private var dnsConfigGeneration = 0L
    private val dnsCache = DnsCache()
    private val inFlightDns = HashMap<InFlightDnsKey, MutableList<PendingDnsWaiter>>()
    private val sessions = ConcurrentHashMap<String, UdpSession>()
    private val executor: ExecutorService = Executors.newCachedThreadPool()
    private val dnsExecutor: ThreadPoolExecutor = ThreadPoolExecutor(
        DNS_MAX_THREADS,
        DNS_MAX_THREADS,
        30L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(DNS_QUEUE_CAPACITY),
        ThreadFactory { runnable ->
            Thread(runnable, "Netrix-DnsWorker").apply { isDaemon = true }
        }
    ).apply { allowCoreThreadTimeOut(true) }
    private val bytesIn = AtomicLong(0)
    private val bytesOut = AtomicLong(0)
    private val lastQuicLogMs = AtomicLong(0L)

    @Volatile
    private var isRunning = true

    fun updateSettings(newSettings: DpiSettings) {
        synchronized(dnsStateLock) {
            val prev = settings
            settings = newSettings
            if (prev.useDoh != newSettings.useDoh ||
                prev.customDnsEnabled != newSettings.customDnsEnabled ||
                prev.customDns != newSettings.customDns
            ) {
                dnsConfigGeneration++
                dnsCache.clear()
                inFlightDns.clear()
                dnsExecutor.queue.clear()
            }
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

    private fun effectiveResolverScope(currentSettings: DpiSettings, dstIp: InetAddress): String {
        return resolverScopeFor(currentSettings, dstIp)
    }

    private fun handleDnsQuery(packet: Packet, payload: ByteArray) {
        if (payload.size < DNS_HEADER_SIZE) return
        val querySnapshot = payload.copyOf()
        val srcIp = packet.sourceAddress
        val dstIp = packet.destinationAddress
        val srcPort = packet.sourcePort
        val dstPort = packet.destinationPort

        val cached: ByteArray?
        val currentSettings: DpiSettings
        val inFlightKey: InFlightDnsKey
        var shouldSubmit = false

        synchronized(dnsStateLock) {
            if (!isRunning) return
            val gen = dnsConfigGeneration
            currentSettings = settings
            val scope = effectiveResolverScope(currentSettings, dstIp)
            cached = dnsCache.get(querySnapshot, scope)
            inFlightKey = InFlightDnsKey(gen, scope, querySnapshot.copyOfRange(2, querySnapshot.size))

            if (cached == null) {
                val waiter = PendingDnsWaiter(
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    txId0 = querySnapshot[0],
                    txId1 = querySnapshot[1]
                )
                val existing = inFlightDns[inFlightKey]
                if (existing != null) {
                    if (existing.size < MAX_WAITERS_PER_DNS_KEY) {
                        existing.add(waiter)
                        bytesOut.addAndGet(querySnapshot.size.toLong())
                    }
                    return
                }
                if (inFlightDns.size >= MAX_INFLIGHT_DNS_KEYS) {
                    LogManager.w("DNS in-flight limit reached, dropping query")
                    return
                }
                inFlightDns[inFlightKey] = mutableListOf(waiter)
                shouldSubmit = true
            }
        }

        if (cached != null) {
            bytesOut.addAndGet(querySnapshot.size.toLong())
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

        if (!shouldSubmit) return
        bytesOut.addAndGet(querySnapshot.size.toLong())
        try {
            dnsExecutor.execute {
                resolveAndReplyDns(inFlightKey, querySnapshot, dstIp, dstPort, currentSettings)
            }
        } catch (e: RejectedExecutionException) {
            synchronized(dnsStateLock) {
                inFlightDns.remove(inFlightKey)
            }
            LogManager.w("DNS queue full, dropping query: ${e.message}")
        }
    }

    private fun resolveAndReplyDns(
        key: InFlightDnsKey,
        query: ByteArray,
        dstIp: InetAddress,
        dstPort: Int,
        currentSettings: DpiSettings
    ) {
        val stillCurrent = synchronized(dnsStateLock) {
            if (!isRunning || key.generation != dnsConfigGeneration) {
                inFlightDns.remove(key)
                false
            } else {
                true
            }
        }
        if (!stillCurrent) return

        var responseData: ByteArray? = null
        try {
            if (currentSettings.useDoh) {
                val endpoints = DohClient.endpointsFor(
                    customDnsEnabled = currentSettings.customDnsEnabled,
                    customDns = currentSettings.customDns
                )
                val dohResponse = DohClient.resolve(vpnService, query, endpoints)
                if (dohResponse != null && DnsCache.matchesQueryResponse(query, dohResponse)) {
                    responseData = dohResponse
                }
            }

            if (responseData == null && isRunning) {
                val canFallback = synchronized(dnsStateLock) {
                    isRunning && key.generation == dnsConfigGeneration
                }
                if (canFallback) {
                    responseData = resolveViaUdpFallback(query, dstIp, dstPort, currentSettings)
                }
            }
        } catch (e: Exception) {
            LogManager.e("DNS Error: ${e.message}")
        } finally {
            val waiters: List<PendingDnsWaiter>
            val validResponse: ByteArray?
            synchronized(dnsStateLock) {
                waiters = inFlightDns.remove(key).orEmpty()
                val candidate = responseData
                if (isRunning &&
                    key.generation == dnsConfigGeneration &&
                    candidate != null &&
                    candidate.isNotEmpty() &&
                    DnsCache.matchesQueryResponse(query, candidate)
                ) {
                    dnsCache.put(query, candidate, key.resolverScope)
                    validResponse = candidate
                } else {
                    validResponse = null
                }
            }

            if (validResponse != null) {
                for (waiter in waiters) {
                    val patched = validResponse.copyOf()
                    patched[0] = waiter.txId0
                    patched[1] = waiter.txId1
                    bytesIn.addAndGet(patched.size.toLong())
                    val reply = PacketBuilder.buildUdpPacket(
                        srcIp = waiter.dstIp,
                        dstIp = waiter.srcIp,
                        srcPort = waiter.dstPort,
                        dstPort = waiter.srcPort,
                        payload = patched
                    )
                    tunWriter.write(bufferToByteArray(reply))
                }
            }
        }
    }

    private fun resolveViaUdpFallback(
        query: ByteArray,
        originalDnsIp: InetAddress,
        dstPort: Int,
        currentSettings: DpiSettings
    ): ByteArray? {
        if (query.size < DNS_HEADER_SIZE) return null
        return try {
            DatagramSocket().use { socket ->
                if (!vpnService.protect(socket)) {
                    return null
                }
                val targetIp = if (currentSettings.customDnsEnabled) {
                    InetAddress.getByName(currentSettings.customDns.trim())
                } else {
                    originalDnsIp
                }
                socket.connect(targetIp, dstPort)
                LogManager.i("DNS UDP Fallback -> ${targetIp.hostAddress}")
                socket.send(DatagramPacket(query, query.size))

                val buffer = ByteArray(MAX_DNS_PACKET_SIZE)
                val receivePacket = DatagramPacket(buffer, buffer.size)
                val deadlineMs = System.currentTimeMillis() + DNS_UDP_TIMEOUT
                while (isRunning) {
                    val remainingMs = deadlineMs - System.currentTimeMillis()
                    if (remainingMs <= 0L) return null
                    socket.soTimeout = remainingMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    receivePacket.length = buffer.size
                    socket.receive(receivePacket)
                    if (receivePacket.address != targetIp || receivePacket.port != dstPort) {
                        continue
                    }
                    val candidate = buffer.copyOf(receivePacket.length)
                    if (DnsCache.matchesQueryResponse(query, candidate)) {
                        return candidate
                    }
                }
                null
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
            val buffer = ByteArray(MAX_UDP_PACKET_SIZE)
            val receivePacket = DatagramPacket(buffer, buffer.size)

            while (isRunning && sessions.containsKey(session.key)) {
                try {
                    receivePacket.length = buffer.size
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
        synchronized(dnsStateLock) {
            isRunning = false
            dnsConfigGeneration++
            dnsCache.clear()
            inFlightDns.clear()
            dnsExecutor.queue.clear()
        }
        dnsExecutor.shutdownNow()
        executor.shutdownNow()
        sessions.keys.toList().forEach { closeSession(it) }
    }
}