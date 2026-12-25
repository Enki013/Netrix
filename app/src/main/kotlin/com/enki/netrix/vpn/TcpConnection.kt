package com.enki.netrix.vpn

import android.net.VpnService
import com.enki.netrix.data.DpiSettings
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class TcpConnection(
    private val vpnService: VpnService,
    private val tunWriter: TunWriter,
    initialSettings: DpiSettings
) {
    companion object {
        private const val CONNECT_TIMEOUT = 5_000
        private const val READ_TIMEOUT = 60_000
        private const val WINDOW_SIZE = 65535
        private const val MAX_TCP_PAYLOAD = 1400
        private const val CLIENT_HELLO_REASSEMBLY_TIMEOUT_MS = 150L
        private const val SEQ_MASK = 0xFFFFFFFFL
        private val FIN_SENTINEL = ByteArray(0)
        private val CLOSE_SENTINEL = ByteArray(0)
    }

    @Volatile
    private var settings: DpiSettings = initialSettings

    private val sessions = ConcurrentHashMap<String, TcpSession>()
    private val threadCounter = AtomicInteger(0)
    private val executor: ExecutorService = Executors.newCachedThreadPool(ThreadFactory { runnable ->
        Thread(runnable, "Netrix-TCP-${threadCounter.incrementAndGet()}").apply {
            isDaemon = true
        }
    })

    @Volatile
    private var isRunning = true
    private val bytesIn = AtomicLong(0)
    private val bytesOut = AtomicLong(0)

    fun updateSettings(newSettings: DpiSettings) {
        settings = newSettings
        LogManager.i("TCP settings updated")
    }

    enum class SessionState { SYN_RECEIVED, CONNECTING, ESTABLISHED, FIN_WAIT, CLOSED }

    class TcpSession(
        val key: String,
        val srcIp: java.net.InetAddress,
        val srcPort: Int,
        val dstIp: java.net.InetAddress,
        val dstPort: Int
    ) {
        val lock = ReentrantLock()
        val outboundLock = ReentrantLock()
        val seqTracker = TcpSequenceTracker()
        val writeQueue = LinkedBlockingQueue<ByteArray>()

        @Volatile var socket: Socket? = null
        @Volatile var state: SessionState = SessionState.SYN_RECEIVED

        var serverSeq: Long = (System.nanoTime() and 0x7FFFFFFFL)
        var theirAckNum: Long = 0L

        @Volatile var clientFinReceived: Boolean = false
        var serverFinSent: Boolean = false
        var serverRstSent: Boolean = false
        var firstDataSent: Boolean = false
        val isHttps: Boolean = dstPort == 443

        @Volatile var lastActivity: Long = System.currentTimeMillis()
    }

    fun processPacket(packet: Packet) {
        if (!isRunning) return
        val key = packet.connectionKey
        try {
            if (packet.isRst) {
                handleRst(key)
                return
            }
            if (packet.isSyn && !packet.isAck) {
                handleSyn(packet, key)
                return
            }
            if (packet.isAck && packet.hasPayload) {
                handleData(packet, key)
            } else if (packet.isAck && !packet.isFin) {
                handleAck(packet, key)
            }
            if (packet.isFin) {
                handleFin(packet, key)
            }
        } catch (e: Exception) {
            LogManager.e("TCP Error [$key]: ${e.message}")
            closeSession(key)
        }
    }

    private fun handleSyn(packet: Packet, key: String) {
        val dest = "${packet.destinationAddress.hostAddress}:${packet.destinationPort}"
        LogManager.i("TCP Request Started -> $dest")

        sessions[key]?.let { if (it.state != SessionState.CLOSED) closeSession(it) }

        val session = TcpSession(
            key = key,
            srcIp = packet.sourceAddress,
            srcPort = packet.sourcePort,
            dstIp = packet.destinationAddress,
            dstPort = packet.destinationPort
        )

        val synAckAccepted = session.lock.withLock {
            session.seqTracker.initialize(packet.sequenceNumber)
            sessions[key] = session
            if (sendTcpPacketLocked(session, Packet.TCP_SYN or Packet.TCP_ACK, mss = MAX_TCP_PAYLOAD)) {
                session.serverSeq = (session.serverSeq + 1L) and SEQ_MASK
                session.state = SessionState.CONNECTING
                true
            } else {
                sessions.remove(key, session)
                session.state = SessionState.CLOSED
                false
            }
        }

        if (!synAckAccepted) {
            LogManager.w("SYN-ACK rejected by TunWriter for $dest")
            return
        }

        executor.submit { connectAndRunSession(session) }
    }

    private fun connectAndRunSession(session: TcpSession) {
        val dest = "${session.dstIp.hostAddress}:${session.dstPort}"
        var socket: Socket? = null
        try {
            val newSocket = Socket()
            socket = newSocket
            newSocket.bind(InetSocketAddress(0))

            if (!vpnService.protect(newSocket)) {
                throw IOException("VpnService.protect failed")
            }

            newSocket.tcpNoDelay = settings.enableTcpNodelay
            newSocket.keepAlive = true
            newSocket.soTimeout = READ_TIMEOUT
            newSocket.sendBufferSize = settings.bufferSize
            newSocket.receiveBufferSize = settings.bufferSize

            newSocket.connect(InetSocketAddress(session.dstIp, session.dstPort), CONNECT_TIMEOUT)

            val shouldContinue = session.lock.withLock {
                if (!isRunning || session.state == SessionState.CLOSED) {
                    false
                } else {
                    session.socket = newSocket
                    session.state = SessionState.ESTABLISHED
                    true
                }
            }

            if (!shouldContinue) {
                runCatching { newSocket.close() }
                return
            }

            LogManager.i("Connection Established ✓ $dest")

            executor.submit { readFromServer(session, newSocket) }
            runWriterLoop(session, newSocket)
        } catch (e: Exception) {
            if (isRunning && session.state != SessionState.CLOSED) {
                LogManager.e("Connection Failed ($dest): ${e.message}")
                sendRst(session)
            }
            runCatching { socket?.close() }
            closeSession(session)
        }
    }

    private fun runWriterLoop(session: TcpSession, socket: Socket) {
        try {
            while (isRunning && session.state != SessionState.CLOSED && !socket.isClosed) {
                val chunk = session.writeQueue.take()
                if (chunk === CLOSE_SENTINEL) break
                if (chunk === FIN_SENTINEL) {
                    runCatching { socket.shutdownOutput() }
                    break
                }

                if (!session.firstDataSent) {
                    session.firstDataSent = true
                    var payloadToSend = chunk
                    var sawFin = false
                    var shouldAbort = false

                    if (TlsParser.isTlsClientHello(chunk)) {
                        val expectedTotal = TlsParser.getTlsRecordTotalLength(chunk)
                        if (expectedTotal != null && chunk.size < expectedTotal) {
                            val baos = ByteArrayOutputStream(expectedTotal)
                            baos.write(chunk)
                            val deadlineNs = System.nanoTime() + CLIENT_HELLO_REASSEMBLY_TIMEOUT_MS * 1_000_000L

                            while (baos.size() < expectedTotal && isRunning && session.state != SessionState.CLOSED) {
                                val remainingMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                                if (remainingMs <= 0L) break
                                val next = session.writeQueue.poll(remainingMs, TimeUnit.MILLISECONDS) ?: break
                                if (next === CLOSE_SENTINEL) {
                                    shouldAbort = true
                                    break
                                }
                                if (next === FIN_SENTINEL) {
                                    sawFin = true
                                    break
                                }
                                baos.write(next)
                            }
                            payloadToSend = baos.toByteArray()
                        }
                    } else if (settings.desyncHttp && DpiBypass.isIncompleteHttpRequestPrefix(chunk)) {
                        val baos = ByteArrayOutputStream(minOf(DpiBypass.MAX_HTTP_HEADER_REASSEMBLY_BYTES, 1024))
                        baos.write(chunk)
                        val deadlineNs = System.nanoTime() + CLIENT_HELLO_REASSEMBLY_TIMEOUT_MS * 1_000_000L

                        while (baos.size() < DpiBypass.MAX_HTTP_HEADER_REASSEMBLY_BYTES &&
                            isRunning &&
                            session.state != SessionState.CLOSED
                        ) {
                            val remainingMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                            if (remainingMs <= 0L) break
                            val next = session.writeQueue.poll(remainingMs, TimeUnit.MILLISECONDS) ?: break
                            if (next === CLOSE_SENTINEL) {
                                shouldAbort = true
                                break
                            }
                            if (next === FIN_SENTINEL) {
                                sawFin = true
                                break
                            }
                            baos.write(next)
                            val current = baos.toByteArray()
                            if (!DpiBypass.isIncompleteHttpRequestPrefix(current)) {
                                payloadToSend = current
                                break
                            }
                            payloadToSend = current
                        }
                    }

                    if (shouldAbort) break

                    val sentOk = DpiBypass(settings).sendWithBypass(socket, payloadToSend, session.isHttps)
                    if (!sentOk) {
                        throw IOException("Bypass write failed")
                    }
                    bytesOut.addAndGet(payloadToSend.size.toLong())
                    session.lastActivity = System.currentTimeMillis()

                    if (sawFin) {
                        runCatching { socket.shutdownOutput() }
                        break
                    }
                } else {
                    val out = socket.getOutputStream()
                    out.write(chunk)
                    out.flush()
                    bytesOut.addAndGet(chunk.size.toLong())
                    session.lastActivity = System.currentTimeMillis()
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (e: IOException) {
            if (isRunning && session.state != SessionState.CLOSED) {
                LogManager.e("Data Send Error (${session.dstIp.hostAddress}): ${e.message}")
                sendRst(session)
            }
            closeSession(session)
        }
    }

    private fun readFromServer(session: TcpSession, socket: Socket) {
        val buffer = ByteArray(16384)
        try {
            val input = socket.getInputStream()
            while (isRunning && session.state != SessionState.CLOSED && !socket.isClosed) {
                val bytesRead = try {
                    input.read(buffer)
                } catch (_: SocketTimeoutException) {
                    // Keep the session open while upload traffic is still flowing.
                    if (System.currentTimeMillis() - session.lastActivity < READ_TIMEOUT) {
                        continue
                    }
                    sendFin(session)
                    break
                }
                when {
                    bytesRead > 0 -> {
                        bytesIn.addAndGet(bytesRead.toLong())
                        session.lastActivity = System.currentTimeMillis()
                        if (!sendToClient(session, buffer.copyOf(bytesRead))) {
                            if (isRunning && session.state != SessionState.CLOSED && tunWriter.isRunning()) {
                                sendRst(session, retryOnCongestion = true)
                            }
                            break
                        }
                    }
                    bytesRead == -1 -> {
                        LogManager.i("Server Closed Connection: ${session.dstIp.hostAddress}")
                        sendFin(session)
                        break
                    }
                }
            }
        } catch (e: IOException) {
            if (isRunning && session.state != SessionState.CLOSED) {
                LogManager.e("Data Read Error (${session.dstIp.hostAddress}): ${e.message}")
                sendRst(session)
            }
        } finally {
            closeSession(session)
        }
    }

    private fun handleData(packet: Packet, key: String) {
        val session = sessions[key] ?: run {
            sendStatelessRst(packet)
            return
        }
        val payload = packet.getPayload()
        if (payload.isEmpty()) return

        session.lock.withLock {
            if (session.state == SessionState.CLOSED || session.clientFinReceived) return
            session.lastActivity = System.currentTimeMillis()
            val readyChunks = session.seqTracker.onSegment(packet.sequenceNumber, payload)
            val finReady = session.seqTracker.consumePendingFinIfReady()

            sendTcpPacketLocked(session, Packet.TCP_ACK)

            for (chunk in readyChunks) {
                session.writeQueue.offer(chunk)
            }
            if (finReady) {
                session.clientFinReceived = true
                session.writeQueue.offer(FIN_SENTINEL)
            }
        }
    }

    private fun handleAck(packet: Packet, key: String) {
        val session = sessions[key] ?: return
        session.lock.withLock {
            session.theirAckNum = packet.acknowledgmentNumber
            session.lastActivity = System.currentTimeMillis()
        }
    }

    private fun handleFin(packet: Packet, key: String) {
        val session = sessions[key] ?: return
        LogManager.i("Client Terminated Write Half (FIN): ${session.dstIp.hostAddress}")

        session.lock.withLock {
            if (session.state == SessionState.CLOSED || session.clientFinReceived) return
            session.lastActivity = System.currentTimeMillis()
            val finSeq = (packet.sequenceNumber + packet.payloadSize) and SEQ_MASK
            val finReady = session.seqTracker.onFin(finSeq)
            sendTcpPacketLocked(session, Packet.TCP_ACK)
            if (finReady) {
                session.clientFinReceived = true
                session.writeQueue.offer(FIN_SENTINEL)
            }
        }
    }

    private fun handleRst(key: String) {
        closeSession(key)
    }

    private fun sendToClient(session: TcpSession, data: ByteArray): Boolean {
        var offset = 0
        while (offset < data.size && isRunning && session.state != SessionState.CLOSED) {
            val chunkSize = minOf(MAX_TCP_PAYLOAD, data.size - offset)
            val sent = session.outboundLock.withLock {
                val bytes = session.lock.withLock {
                    if (session.state == SessionState.CLOSED) return false
                    val packet = PacketBuilder.buildTcpPacket(
                        srcIp = session.dstIp,
                        dstIp = session.srcIp,
                        srcPort = session.dstPort,
                        dstPort = session.srcPort,
                        seqNum = session.serverSeq,
                        ackNum = session.seqTracker.nextExpectedSeq,
                        flags = Packet.TCP_PSH or Packet.TCP_ACK,
                        windowSize = WINDOW_SIZE,
                        payload = data.copyOfRange(offset, offset + chunkSize)
                    )
                    bufferToByteArray(packet)
                }

                if (!tunWriter.writeBlocking(bytes)) {
                    LogManager.w("TCP segment rejected by TunWriter; closing ${session.dstIp.hostAddress}")
                    false
                } else {
                    session.lock.withLock {
                        session.serverSeq = (session.serverSeq + chunkSize) and SEQ_MASK
                    }
                    true
                }
            }
            if (!sent) return false
            offset += chunkSize
        }
        return true
    }

    private fun sendTcpPacketLocked(session: TcpSession, flags: Int, mss: Int? = null): Boolean {
        val packet = PacketBuilder.buildTcpPacket(
            srcIp = session.dstIp,
            dstIp = session.srcIp,
            srcPort = session.dstPort,
            dstPort = session.srcPort,
            seqNum = session.serverSeq,
            ackNum = session.seqTracker.nextExpectedSeq,
            flags = flags,
            windowSize = WINDOW_SIZE,
            payload = ByteArray(0),
            mss = mss
        )
        return tunWriter.write(bufferToByteArray(packet))
    }

    private fun sendFin(session: TcpSession) {
        session.outboundLock.withLock {
            val finBytes = session.lock.withLock {
                if (session.state == SessionState.CLOSED || session.serverFinSent || session.serverRstSent) return
                val packet = PacketBuilder.buildTcpPacket(
                    srcIp = session.dstIp,
                    dstIp = session.srcIp,
                    srcPort = session.dstPort,
                    dstPort = session.srcPort,
                    seqNum = session.serverSeq,
                    ackNum = session.seqTracker.nextExpectedSeq,
                    flags = Packet.TCP_FIN or Packet.TCP_ACK,
                    windowSize = WINDOW_SIZE,
                    payload = ByteArray(0)
                )
                bufferToByteArray(packet)
            }

            if (!tunWriter.writeBlocking(finBytes, 1000L)) {
                LogManager.w("FIN-ACK rejected by TunWriter for ${session.dstIp.hostAddress}")
                return
            }

            session.lock.withLock {
                if (session.state == SessionState.CLOSED || session.serverFinSent || session.serverRstSent) return
                session.serverFinSent = true
                session.state = SessionState.FIN_WAIT
                session.serverSeq = (session.serverSeq + 1L) and SEQ_MASK
            }
        }
    }

    private fun sendRst(session: TcpSession, retryOnCongestion: Boolean = false) {
        session.outboundLock.withLock {
            val rstBytes = session.lock.withLock {
                if (session.state == SessionState.CLOSED || session.serverRstSent) return
                val packet = PacketBuilder.buildTcpPacket(
                    srcIp = session.dstIp,
                    dstIp = session.srcIp,
                    srcPort = session.dstPort,
                    dstPort = session.srcPort,
                    seqNum = session.serverSeq,
                    ackNum = session.seqTracker.nextExpectedSeq,
                    flags = Packet.TCP_RST or Packet.TCP_ACK,
                    windowSize = WINDOW_SIZE,
                    payload = ByteArray(0)
                )
                bufferToByteArray(packet)
            }

            val maxAttempts = if (retryOnCongestion) 3 else 1
            val timeoutMs = if (retryOnCongestion) 1000L else 500L
            var sent = false
            var attempt = 0
            while (attempt < maxAttempts && isRunning && tunWriter.isRunning()) {
                if (tunWriter.writeBlocking(rstBytes, timeoutMs)) {
                    sent = true
                    break
                }
                attempt++
            }

            if (sent) {
                session.lock.withLock {
                    session.serverRstSent = true
                }
            } else {
                LogManager.w("RST-ACK rejected by TunWriter for ${session.dstIp.hostAddress}")
            }
        }
    }

    private fun sendStatelessRst(packet: Packet) {
        if (!packet.isAck || packet.isRst) return
        val rstPacket = PacketBuilder.buildTcpPacket(
            srcIp = packet.destinationAddress,
            dstIp = packet.sourceAddress,
            srcPort = packet.destinationPort,
            dstPort = packet.sourcePort,
            seqNum = packet.acknowledgmentNumber,
            ackNum = 0L,
            flags = Packet.TCP_RST,
            windowSize = 0,
            payload = ByteArray(0)
        )
        tunWriter.write(bufferToByteArray(rstPacket))
    }

    private fun bufferToByteArray(buffer: ByteBuffer): ByteArray {
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        return data
    }

    private fun closeSession(session: TcpSession) {
        sessions.remove(session.key, session)
        terminateSession(session)
    }

    private fun closeSession(key: String) {
        sessions.remove(key)?.let { terminateSession(it) }
    }

    private fun terminateSession(session: TcpSession) {
        session.lock.withLock {
            if (session.state == SessionState.CLOSED) return
            session.state = SessionState.CLOSED
            session.writeQueue.clear()
            session.writeQueue.offer(CLOSE_SENTINEL)
            runCatching { session.socket?.close() }
            session.socket = null
        }
    }

    fun getStats(): Pair<Long, Long> = bytesIn.get() to bytesOut.get()

    fun stop() {
        isRunning = false
        sessions.keys.toList().forEach { closeSession(it) }
        executor.shutdownNow()
    }
}