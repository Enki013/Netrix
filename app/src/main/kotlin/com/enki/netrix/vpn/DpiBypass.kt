package com.enki.netrix.vpn

import com.enki.netrix.data.DesyncMethod
import com.enki.netrix.data.DpiSettings
import java.io.OutputStream
import java.net.Socket

/**
 * Stream-safe DPI bypass implementation for userspace VPN mode.
 *
 * Uses SNI-aware TLS record splitting, SNI-aware TCP splitting, and in-order
 * hostname multi-splitting. Never injects raw fake bytes or reverses segment
 * order on a normal OS TCP socket.
 */
class DpiBypass(
    private val settings: DpiSettings,
    private val sleeper: (Long) -> Unit = { Thread.sleep(it) }
) {
    companion object {
        internal const val MAX_HTTP_HEADER_REASSEMBLY_BYTES = 4096

        /**
         * Returns true when [data] looks like the beginning of an HTTP/1.x request
         * whose request line or Host header has not finished arriving yet.
         */
        internal fun isIncompleteHttpRequestPrefix(data: ByteArray): Boolean {
            if (data.isEmpty() || data.size >= MAX_HTTP_HEADER_REASSEMBLY_BYTES) return false
            if ((data[0].toInt() and 0xFF) == 0x16) return false // TLS ClientHello

            val limit = minOf(data.size, 2048)
            var nlIdx = -1
            for (i in 0 until limit) {
                if (data[i] == '\n'.code.toByte()) {
                    nlIdx = i
                    break
                }
            }

            if (nlIdx >= 0) {
                val lineEnd = if (nlIdx > 0 && data[nlIdx - 1] == '\r'.code.toByte()) nlIdx - 1 else nlIdx
                if (!isHttpRequestLine(data, lineEnd)) return false
                return !hasCompleteHeaderEnd(data) && !hasCompleteHostLine(data, nlIdx + 1)
            }

            val effectiveLen = if (data[data.size - 1] == '\r'.code.toByte()) data.size - 1 else data.size
            if (effectiveLen == 0) return false

            // Method token prefix: 1..24 RFC 9110 tchar bytes.
            var sp1 = -1
            for (i in 0 until effectiveLen) {
                val b = data[i].toInt() and 0xFF
                if (b == ' '.code) {
                    sp1 = i
                    break
                }
                if (i >= 24 || !isHttpTokenChar(b)) return false
            }
            if (sp1 == 0) return false
            if (sp1 < 0) return true

            // Request target prefix: printable non-space ASCII bytes.
            var sp2 = -1
            for (i in sp1 + 1 until effectiveLen) {
                val b = data[i].toInt() and 0xFF
                if (b == ' '.code) {
                    sp2 = i
                    break
                }
                if (b !in 0x21..0x7E) return false
            }
            if (sp2 < 0) return true
            if (sp2 == sp1 + 1) return false

            // HTTP/1.x version prefix.
            val verStart = sp2 + 1
            val verLen = effectiveLen - verStart
            if (verLen > 8) return false
            val verPrefix = "HTTP/1."
            for (i in 0 until minOf(verLen, verPrefix.length)) {
                if ((data[verStart + i].toInt() and 0xFF).toChar() != verPrefix[i]) return false
            }
            if (verLen == 8) {
                val minor = data[verStart + 7].toInt() and 0xFF
                if (minor !in '0'.code..'9'.code) return false
            }
            return true
        }

        internal fun isHttpRequestLine(data: ByteArray, lineEnd: Int): Boolean {
            if (lineEnd < 14) return false // Minimum: "GET / HTTP/1.0"

            // Method token: 1..24 RFC 9110 tchar bytes followed by SP.
            var sp1 = -1
            for (i in 0 until minOf(lineEnd, 25)) {
                val b = data[i].toInt() and 0xFF
                if (b == ' '.code) {
                    sp1 = i
                    break
                }
                if (!isHttpTokenChar(b)) return false
            }
            if (sp1 <= 0 || sp1 > 24) return false

            // Non-empty request target followed by SP.
            var sp2 = -1
            for (i in sp1 + 1 until lineEnd) {
                if (data[i] == ' '.code.toByte()) {
                    sp2 = i
                    break
                }
            }
            if (sp2 <= sp1 + 1) return false

            // Exact HTTP/1.x version token at end of request line.
            val verStart = sp2 + 1
            if (lineEnd - verStart != 8) return false
            if (data[verStart] != 'H'.code.toByte() ||
                data[verStart + 1] != 'T'.code.toByte() ||
                data[verStart + 2] != 'T'.code.toByte() ||
                data[verStart + 3] != 'P'.code.toByte() ||
                data[verStart + 4] != '/'.code.toByte() ||
                data[verStart + 5] != '1'.code.toByte() ||
                data[verStart + 6] != '.'.code.toByte()
            ) {
                return false
            }
            val minor = data[verStart + 7].toInt() and 0xFF
            return minor in '0'.code..'9'.code
        }

        private fun isHttpTokenChar(b: Int): Boolean {
            return (b in 'A'.code..'Z'.code) ||
                (b in 'a'.code..'z'.code) ||
                (b in '0'.code..'9'.code) ||
                b == '!'.code || b == '#'.code || b == '$'.code || b == '%'.code ||
                b == '&'.code || b == '\''.code || b == '*'.code || b == '+'.code ||
                b == '-'.code || b == '.'.code || b == '^'.code || b == '_'.code ||
                b == '`'.code || b == '|'.code || b == '~'.code
        }

        private fun hasCompleteHeaderEnd(data: ByteArray): Boolean {
            for (i in 0 until data.size - 3) {
                if (data[i] == '\r'.code.toByte() &&
                    data[i + 1] == '\n'.code.toByte() &&
                    data[i + 2] == '\r'.code.toByte() &&
                    data[i + 3] == '\n'.code.toByte()
                ) {
                    return true
                }
            }
            return false
        }

        private fun hasCompleteHostLine(data: ByteArray, startOffset: Int): Boolean {
            var lineStart = startOffset
            while (lineStart < data.size) {
                var lineEnd = -1
                for (i in lineStart until data.size) {
                    if (data[i] == '\n'.code.toByte()) {
                        lineEnd = i
                        break
                    }
                }
                if (lineEnd < 0) return false
                val effectiveEnd = if (lineEnd > lineStart && data[lineEnd - 1] == '\r'.code.toByte()) {
                    lineEnd - 1
                } else {
                    lineEnd
                }
                if (effectiveEnd - lineStart >= 5 && startsWithIgnoreCaseStatic(data, lineStart, "Host:")) {
                    return true
                }
                lineStart = lineEnd + 1
            }
            return false
        }

        private fun startsWithIgnoreCaseStatic(data: ByteArray, offset: Int, target: String): Boolean {
            if (offset + target.length > data.size) return false
            for (i in target.indices) {
                val b = (data[offset + i].toInt() and 0xFF).toChar().lowercaseChar()
                if (b != target[i].lowercaseChar()) return false
            }
            return true
        }
    }

    private data class HttpHostLocation(
        val hostname: String,
        val valueStart: Int,
        val valueLength: Int
    )

    fun sendWithBypass(socket: Socket, data: ByteArray, isHttps: Boolean): Boolean {
        if (data.isEmpty()) return false
        val output = socket.getOutputStream()
        return sendWithBypass(output, data, isHttps) {
            if (!socket.tcpNoDelay) {
                runCatching { socket.tcpNoDelay = true }
            }
        }
    }

    internal fun sendWithBypass(
        output: OutputStream,
        data: ByteArray,
        isHttps: Boolean,
        onBeforeDesync: (() -> Unit)? = null
    ): Boolean {
        if (data.isEmpty()) return false
        var anyWritten = false

        return try {
            // Detect TLS ClientHello regardless of destination port (handles 443, 8443, etc.).
            val isTls = TlsParser.isTlsClientHello(data)
            val isHttp = !isTls && isHttpRequest(data)

            val sni = if (isTls) TlsParser.findSni(data) else null
            val httpHost = if (isHttp) findHttpHost(data) else null
            val hostname = sni?.hostname ?: httpHost?.hostname

            if (hostname != null && DomainMatcher.isWhitelisted(hostname, settings.whitelist)) {
                LogManager.i("Whitelist Match: $hostname (Bypass Skipped)")
                anyWritten = true
                return sendDirect(output, data)
            }

            val shouldBypass = (isTls && settings.desyncHttps) || (isHttp && settings.desyncHttp)
            if (!shouldBypass || data.size < 2) {
                anyWritten = true
                return sendDirect(output, data)
            }

            onBeforeDesync?.invoke()

            val processed = if (isHttp && settings.mixHostCase) mixHostHeaderCase(data) else data
            val splitPos = resolveSplitPosition(processed.size, isTls, sni, httpHost)
            val protocol = if (isTls || isHttps) "HTTPS" else "HTTP"
            val labelHost = hostname ?: "unknown"

            anyWritten = true
            when (settings.desyncMethod.safeForVpnStream()) {
                DesyncMethod.TLS_RECORD_SPLIT -> {
                    if (isTls) {
                        val splitRecords = TlsParser.splitTlsRecord(processed, splitPos)
                        if (splitRecords != null) {
                            LogManager.bypass("BYPASS: $protocol TLS Record Split @ $splitPos -> $labelHost")
                            sendChunks(output, listOf(splitRecords.first, splitRecords.second))
                        } else {
                            LogManager.bypass("BYPASS: $protocol Split (incomplete record fallback) @ $splitPos -> $labelHost")
                            sendSplit(output, processed, splitPos)
                        }
                    } else {
                        LogManager.bypass("BYPASS: $protocol Split @ $splitPos -> $labelHost")
                        sendSplit(output, processed, splitPos)
                    }
                }
                DesyncMethod.SPLIT -> {
                    LogManager.bypass("BYPASS: $protocol Split @ $splitPos -> $labelHost")
                    sendSplit(output, processed, splitPos)
                }
                DesyncMethod.DISORDER -> {
                    LogManager.bypass("BYPASS: $protocol Multi-Split (in-order) -> $labelHost")
                    sendMultiSplit(output, processed, sni, httpHost)
                }
                else -> {
                    sendSplit(output, processed, splitPos)
                }
            }
        } catch (e: Exception) {
            LogManager.e("Bypass Error: ${e.message}")
            if (!anyWritten) {
                try {
                    sendDirect(output, data)
                } catch (e2: Exception) {
                    LogManager.e("Fallback send also failed: ${e2.message}")
                    false
                }
            } else {
                false
            }
        }
    }

    private fun resolveSplitPosition(
        dataSize: Int,
        isTls: Boolean,
        sni: TlsParser.SniLocation?,
        httpHost: HttpHostLocation?
    ): Int {
        return when {
            sni != null && sni.length > 1 ->
                (sni.startOffset + sni.length / 2).coerceIn(6, dataSize - 1)
            httpHost != null && httpHost.valueLength > 1 ->
                (httpHost.valueStart + httpHost.valueLength / 2).coerceIn(1, dataSize - 1)
            isTls ->
                settings.firstPacketSize.coerceIn(1, dataSize - 1)
            else ->
                settings.firstPacketSize.coerceIn(1, dataSize - 1)
        }
    }

    private fun sendDirect(output: OutputStream, data: ByteArray): Boolean {
        output.write(data)
        output.flush()
        return true
    }

    private fun sendSplit(output: OutputStream, data: ByteArray, splitPos: Int): Boolean {
        val safeSplit = splitPos.coerceIn(1, data.size - 1)
        output.write(data, 0, safeSplit)
        output.flush()
        delay()
        output.write(data, safeSplit, data.size - safeSplit)
        output.flush()
        return true
    }

    private fun sendChunks(output: OutputStream, chunks: List<ByteArray>): Boolean {
        for (i in chunks.indices) {
            val chunk = chunks[i]
            if (chunk.isEmpty()) continue
            output.write(chunk)
            output.flush()
            if (i < chunks.lastIndex) {
                delay()
            }
        }
        return true
    }

    /**
     * In-order multi-split that shreds the SNI or HTTP Host hostname across multiple
     * TCP segments without reordering bytes (which would corrupt a userspace TLS stream).
     */
    private fun sendMultiSplit(
        output: OutputStream,
        data: ByteArray,
        sni: TlsParser.SniLocation?,
        httpHost: HttpHostLocation?
    ): Boolean {
        val requestedCount = settings.splitCount.coerceIn(2, 10)
        val regionStart: Int
        val regionEnd: Int
        when {
            sni != null && sni.length >= 2 -> {
                regionStart = sni.startOffset
                regionEnd = (sni.startOffset + sni.length).coerceAtMost(data.size)
            }
            httpHost != null && httpHost.valueLength >= 2 -> {
                regionStart = httpHost.valueStart
                regionEnd = (httpHost.valueStart + httpHost.valueLength).coerceAtMost(data.size)
            }
            else -> {
                return sendUniformChunks(output, data, requestedCount)
            }
        }

        val regionLen = regionEnd - regionStart
        val pieces = minOf(requestedCount, regionLen)
        val cutPoints = (1 until pieces)
            .map { i -> regionStart + (regionLen * i) / pieces }
            .filter { it in (regionStart + 1) until regionEnd }
            .distinct()

        if (cutPoints.isEmpty()) {
            return sendSplit(output, data, (regionStart + regionLen / 2).coerceIn(1, data.size - 1))
        }

        val bounds = ArrayList<Int>(cutPoints.size + 2)
        bounds.add(0)
        bounds.addAll(cutPoints)
        bounds.add(data.size)

        for (i in 0 until bounds.lastIndex) {
            val start = bounds[i]
            val end = bounds[i + 1]
            if (end > start) {
                output.write(data, start, end - start)
                output.flush()
                if (i < bounds.lastIndex - 1) {
                    delay()
                }
            }
        }
        return true
    }

    private fun sendUniformChunks(output: OutputStream, data: ByteArray, requestedCount: Int): Boolean {
        val count = minOf(requestedCount, data.size)
        val chunkSize = (data.size / count).coerceAtLeast(1)
        var offset = 0
        while (offset < data.size) {
            val len = minOf(chunkSize, data.size - offset)
            output.write(data, offset, len)
            output.flush()
            offset += len
            if (offset < data.size) {
                delay()
            }
        }
        return true
    }

    private fun delay() {
        if (settings.splitDelay > 0) {
            try {
                sleeper(settings.splitDelay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun isHttpRequest(data: ByteArray): Boolean {
        if (data.size < 14) return false // Minimum: "GET / HTTP/1.0"
        val limit = minOf(data.size, 2048)
        var lineEnd = limit
        for (i in 0 until limit) {
            if (data[i] == '\n'.code.toByte()) {
                lineEnd = if (i > 0 && data[i - 1] == '\r'.code.toByte()) i - 1 else i
                break
            }
        }
        return isHttpRequestLine(data, lineEnd)
    }

    private fun findHttpHost(data: ByteArray): HttpHostLocation? {
        val headerEnd = findHeaderEnd(data)
        var lineStart = 0
        while (lineStart < headerEnd) {
            var lineEnd = lineStart
            while (lineEnd < headerEnd && data[lineEnd] != '\n'.code.toByte()) {
                lineEnd++
            }
            val effectiveEnd = if (lineEnd > lineStart && data[lineEnd - 1] == '\r'.code.toByte()) {
                lineEnd - 1
            } else {
                lineEnd
            }

            if (effectiveEnd - lineStart >= 5 && startsWithIgnoreCase(data, lineStart, "Host:")) {
                var valStart = lineStart + 5
                while (valStart < effectiveEnd && (data[valStart] == ' '.code.toByte() || data[valStart] == '\t'.code.toByte())) {
                    valStart++
                }
                var valEnd = effectiveEnd
                while (valEnd > valStart && (data[valEnd - 1] == ' '.code.toByte() || data[valEnd - 1] == '\t'.code.toByte())) {
                    valEnd--
                }
                if (valEnd > valStart) {
                    val rawValue = String(data, valStart, valEnd - valStart, Charsets.ISO_8859_1)
                    val hostOnly = stripPort(rawValue)
                    return HttpHostLocation(hostOnly, valStart, valEnd - valStart)
                }
            }

            lineStart = lineEnd + 1
        }
        return null
    }

    private fun mixHostHeaderCase(data: ByteArray): ByteArray {
        val headerEnd = findHeaderEnd(data)
        var lineStart = 0
        while (lineStart < headerEnd) {
            var lineEnd = lineStart
            while (lineEnd < headerEnd && data[lineEnd] != '\n'.code.toByte()) {
                lineEnd++
            }
            if (lineEnd - lineStart >= 5 && startsWithIgnoreCase(data, lineStart, "Host:")) {
                val copy = data.copyOf()
                copy[lineStart] = 'h'.code.toByte()
                copy[lineStart + 1] = 'o'.code.toByte()
                copy[lineStart + 2] = 'S'.code.toByte()
                copy[lineStart + 3] = 't'.code.toByte()
                copy[lineStart + 4] = ':'.code.toByte()
                return copy
            }
            lineStart = lineEnd + 1
        }
        return data
    }

    private fun findHeaderEnd(data: ByteArray): Int {
        for (i in 0 until data.size - 3) {
            if (data[i] == '\r'.code.toByte() &&
                data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() &&
                data[i + 3] == '\n'.code.toByte()
            ) {
                return i + 2
            }
        }
        return data.size
    }

    private fun startsWithIgnoreCase(data: ByteArray, offset: Int, target: String): Boolean {
        if (offset + target.length > data.size) return false
        for (i in target.indices) {
            val b = (data[offset + i].toInt() and 0xFF).toChar().lowercaseChar()
            if (b != target[i].lowercaseChar()) return false
        }
        return true
    }

    private fun stripPort(hostHeader: String): String {
        val trimmed = hostHeader.trim()
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket > 1) return trimmed.substring(1, closeBracket)
        }
        val colon = trimmed.indexOf(':')
        return if (colon > 0) trimmed.substring(0, colon) else trimmed
    }
}