package com.enki.netrix.vpn

import android.net.VpnService
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * RFC 8484 DNS-over-HTTPS (DoH) resolver using protected sockets so queries bypass
 * the TUN interface and defeat transparent ISP UDP/53 DNS hijacking.
 */
object DohClient {

    data class DohEndpoint(
        val ip: String,
        val host: String,
        val path: String
    )

    val ADGUARD = DohEndpoint("94.140.14.14", "dns.adguard-dns.com", "/dns-query")
    val CONTROLD = DohEndpoint("76.76.2.2", "freedns.controld.com", "/p0")
    val CLOUDFLARE = DohEndpoint("1.1.1.1", "cloudflare-dns.com", "/dns-query")
    val GOOGLE = DohEndpoint("8.8.8.8", "dns.google", "/dns-query")

    private const val CONNECT_TIMEOUT_MS = 3000
    private const val READ_TIMEOUT_MS = 4000
    private const val MAX_HEADER_BYTES = 16384
    private const val MAX_BODY_BYTES = 65536
    private const val MIN_DNS_MESSAGE_SIZE = 12

    fun endpointsFor(customDnsEnabled: Boolean, customDns: String): List<DohEndpoint> {
        val defaults = listOf(CLOUDFLARE, ADGUARD, GOOGLE)
        if (!customDnsEnabled) return defaults

        val primary = when (customDns.trim()) {
            "94.140.14.14", "94.140.15.15" -> ADGUARD
            "76.76.2.2", "76.76.10.2" -> CONTROLD
            "1.1.1.1", "1.0.0.1" -> CLOUDFLARE
            "8.8.8.8", "8.8.4.4" -> GOOGLE
            else -> null
        }
        return if (primary != null) {
            (listOf(primary) + defaults).distinct()
        } else {
            defaults
        }
    }

    fun resolve(
        vpnService: VpnService,
        queryBytes: ByteArray,
        endpoints: List<DohEndpoint>
    ): ByteArray? {
        if (queryBytes.size < MIN_DNS_MESSAGE_SIZE) return null

        for (endpoint in endpoints) {
            val response = resolveSingle(vpnService, queryBytes, endpoint)
            if (response != null && response.size >= MIN_DNS_MESSAGE_SIZE) {
                return response
            }
        }
        return null
    }

    private fun resolveSingle(
        vpnService: VpnService,
        queryBytes: ByteArray,
        endpoint: DohEndpoint
    ): ByteArray? {
        var plainSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            plainSocket = Socket()
            plainSocket.bind(InetSocketAddress(0))
            if (!vpnService.protect(plainSocket)) {
                LogManager.w("DoH protect() failed for ${endpoint.host}")
                return null
            }
            plainSocket.soTimeout = READ_TIMEOUT_MS
            plainSocket.tcpNoDelay = true
            plainSocket.connect(
                InetSocketAddress(InetAddress.getByName(endpoint.ip), 443),
                CONNECT_TIMEOUT_MS
            )

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(plainSocket, endpoint.host, 443, true) as SSLSocket
            sslSocket.soTimeout = READ_TIMEOUT_MS

            val params = SSLParameters().apply {
                serverNames = listOf(SNIHostName(endpoint.host))
            }
            sslSocket.sslParameters = params
            sslSocket.startHandshake()

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(endpoint.host, sslSocket.session)) {
                LogManager.w("DoH TLS hostname verification failed for ${endpoint.host}")
                return null
            }

            val header = buildString {
                append("POST ${endpoint.path} HTTP/1.1\r\n")
                append("Host: ${endpoint.host}\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Length: ${queryBytes.size}\r\n")
                append("Connection: close\r\n")
                append("\r\n")
            }.toByteArray(Charsets.ISO_8859_1)

            val out = sslSocket.outputStream
            out.write(header)
            out.write(queryBytes)
            out.flush()

            parseHttpResponse(sslSocket.inputStream)
        } catch (e: Exception) {
            LogManager.w("DoH error (${endpoint.host}): ${e.message}")
            null
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { plainSocket?.close() }
        }
    }

    internal fun parseHttpResponse(input: InputStream): ByteArray? {
        val buffered = BufferedInputStream(input)
        val headerOut = ByteArrayOutputStream(256)
        var state = 0 // 0=none, 1=\r, 2=\r\n, 3=\r\n\r

        while (true) {
            val b = buffered.read()
            if (b == -1) return null
            if (headerOut.size() >= MAX_HEADER_BYTES) return null
            headerOut.write(b)

            state = when {
                b == '\r'.code && state == 0 -> 1
                b == '\n'.code && state == 1 -> 2
                b == '\r'.code && state == 2 -> 3
                b == '\n'.code && state == 3 -> break
                b == '\r'.code -> 1
                else -> 0
            }
        }

        val headerText = headerOut.toString(Charsets.ISO_8859_1.name())
        val lines = headerText.split("\r\n")
        val statusLine = lines.firstOrNull() ?: return null
        val statusParts = statusLine.split(" ")
        if (statusParts.size < 2 || statusParts[1] != "200") return null

        var isChunked = false
        var contentLength: Int? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            when {
                name.equals("Transfer-Encoding", ignoreCase = true) &&
                    value.contains("chunked", ignoreCase = true) -> isChunked = true
                name.equals("Content-Length", ignoreCase = true) -> {
                    contentLength = value.toIntOrNull()
                }
            }
        }

        return when {
            isChunked -> readChunkedBody(buffered)
            contentLength != null -> readFixedBody(buffered, contentLength)
            else -> readUntilEofBounded(buffered)
        }
    }

    private fun readFixedBody(input: InputStream, length: Int): ByteArray? {
        if (length !in 0..MAX_BODY_BYTES) return null
        val body = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(body, offset, length - offset)
            if (read == -1) return null
            offset += read
        }
        return body
    }

    private fun readChunkedBody(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readCrLfLine(input) ?: return null
            val semi = sizeLine.indexOf(';')
            val hex = (if (semi >= 0) sizeLine.substring(0, semi) else sizeLine).trim()
            val chunkSize = hex.toIntOrNull(16) ?: return null
            if (chunkSize < 0 || out.size() + chunkSize > MAX_BODY_BYTES) return null
            if (chunkSize == 0) return out.toByteArray()

            val chunk = ByteArray(chunkSize)
            var offset = 0
            while (offset < chunkSize) {
                val read = input.read(chunk, offset, chunkSize - offset)
                if (read == -1) return null
                offset += read
            }
            out.write(chunk)

            // Consume trailing CRLF after chunk payload
            val cr = input.read()
            val lf = input.read()
            if (cr != '\r'.code || lf != '\n'.code) return null
        }
    }

    private fun readCrLfLine(input: InputStream): String? {
        val out = ByteArrayOutputStream(32)
        while (out.size() < 1024) {
            val b = input.read()
            if (b == -1) return null
            if (b == '\r'.code) {
                val next = input.read()
                if (next != '\n'.code) return null
                return out.toString(Charsets.ISO_8859_1.name())
            }
            out.write(b)
        }
        return null
    }

    private fun readUntilEofBounded(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        while (out.size() < MAX_BODY_BYTES) {
            val toRead = minOf(buf.size, MAX_BODY_BYTES - out.size())
            val read = input.read(buf, 0, toRead)
            if (read == -1) break
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }
}
