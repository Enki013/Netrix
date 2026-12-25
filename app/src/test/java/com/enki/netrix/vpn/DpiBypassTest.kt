package com.enki.netrix.vpn

import com.enki.netrix.data.DesyncMethod
import com.enki.netrix.data.DpiSettings
import java.io.OutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DpiBypassTest {

    private class RecordingOutputStream : OutputStream() {
        val chunks = mutableListOf<ByteArray>()
        override fun write(b: Int) {
            chunks.add(byteArrayOf(b.toByte()))
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            chunks.add(b.copyOfRange(off, off + len))
        }
        fun combined(): ByteArray {
            val total = chunks.sumOf { it.size }
            val out = ByteArray(total)
            var pos = 0
            for (c in chunks) {
                System.arraycopy(c, 0, out, pos, c.size)
                pos += c.size
            }
            return out
        }
    }

    @Test
    fun tlsRecordSplitEmitsTwoValidRecordsSplitInsideSni() {
        val hostname = "blocked.example.com"
        val hello = TlsParserTest.buildClientHello(hostname)
        val out = RecordingOutputStream()
        val delays = mutableListOf<Long>()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.TLS_RECORD_SPLIT,
            desyncHttps = true,
            splitDelay = 12L
        )

        val ok = DpiBypass(settings, sleeper = { delays.add(it) }).sendWithBypass(out, hello, isHttps = true)
        assertTrue(ok)
        assertEquals(2, out.chunks.size)
        assertEquals(listOf(12L), delays)

        val rec1 = out.chunks[0]
        val rec2 = out.chunks[1]
        assertEquals(0x16.toByte(), rec1[0])
        assertEquals(0x16.toByte(), rec2[0])
        assertFalse(String(rec1, Charsets.ISO_8859_1).contains(hostname))
        assertFalse(String(rec2, Charsets.ISO_8859_1).contains(hostname))

        val reassembled = rec1.copyOfRange(5, rec1.size) + rec2.copyOfRange(5, rec2.size)
        assertContentEquals(hello.copyOfRange(5, hello.size), reassembled)
    }

    @Test
    fun splitUsesSniMidpointInsteadOfByteTwo() {
        val hostname = "example.org"
        val hello = TlsParserTest.buildClientHello(hostname)
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.SPLIT,
            desyncHttps = true,
            firstPacketSize = 2,
            splitDelay = 5L
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, hello, isHttps = true)
        assertTrue(ok)
        assertEquals(2, out.chunks.size)
        assertTrue(out.chunks[0].size > 40)
        assertFalse(String(out.chunks[0], Charsets.ISO_8859_1).contains(hostname))
        assertFalse(String(out.chunks[1], Charsets.ISO_8859_1).contains(hostname))
        assertContentEquals(hello, out.combined())
    }

    @Test
    fun disorderShredsSniInOrderWithoutCorruptingStream() {
        val hostname = "censored-service.net"
        val hello = TlsParserTest.buildClientHello(hostname)
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.DISORDER,
            desyncHttps = true,
            splitCount = 4,
            splitDelay = 0L
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, hello, isHttps = true)
        assertTrue(ok)
        assertEquals(4, out.chunks.size)
        assertContentEquals(hello, out.combined())
        for (chunk in out.chunks) {
            assertFalse(String(chunk, Charsets.ISO_8859_1).contains(hostname))
        }
    }

    @Test
    fun httpMixesHostHeaderNameAndSplitsInsideValue() {
        val request = "GET / HTTP/1.1\r\nHost: blocked.example.com\r\nUser-Agent: test\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.SPLIT,
            desyncHttp = true,
            mixHostCase = true,
            splitDelay = 0L
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, request, isHttps = false)
        assertTrue(ok)
        assertEquals(2, out.chunks.size)
        val combinedText = String(out.combined(), Charsets.ISO_8859_1)
        assertTrue(combinedText.contains("hoSt: blocked.example.com"))
        assertFalse(String(out.chunks[0], Charsets.ISO_8859_1).contains("blocked.example.com"))
        assertFalse(String(out.chunks[1], Charsets.ISO_8859_1).contains("blocked.example.com"))
    }

    @Test
    fun httpExtensionMethodPropfindMixesHostAndSplitsInsideValue() {
        val request = "PROPFIND /dav HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.SPLIT,
            desyncHttp = true,
            mixHostCase = true,
            splitDelay = 0L
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, request, isHttps = false)
        assertTrue(ok)
        assertEquals(2, out.chunks.size)
        val combinedText = String(out.combined(), Charsets.ISO_8859_1)
        assertTrue(combinedText.contains("hoSt: blocked.example.com"))
        assertFalse(String(out.chunks[0], Charsets.ISO_8859_1).contains("blocked.example.com"))
        assertFalse(String(out.chunks[1], Charsets.ISO_8859_1).contains("blocked.example.com"))

        val nonHttp = "BINARY not-http\r\nHost: blocked.example.com\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        val nonHttpOut = RecordingOutputStream()
        assertTrue(DpiBypass(settings, sleeper = {}).sendWithBypass(nonHttpOut, nonHttp, isHttps = false))
        assertEquals(1, nonHttpOut.chunks.size)
        assertContentEquals(nonHttp, nonHttpOut.combined())
    }

    @Test
    fun whitelistedHostSendsDirectlyWithoutDelay() {
        val hello = TlsParserTest.buildClientHello("sub.play.google.com")
        val out = RecordingOutputStream()
        val delays = mutableListOf<Long>()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.TLS_RECORD_SPLIT,
            desyncHttps = true,
            splitDelay = 20L
        )

        val ok = DpiBypass(settings, sleeper = { delays.add(it) }).sendWithBypass(out, hello, isHttps = true)
        assertTrue(ok)
        assertEquals(1, out.chunks.size)
        assertTrue(delays.isEmpty())
        assertContentEquals(hello, out.combined())
    }

    @Test
    fun detectsTlsClientHelloOnNon443Port() {
        val hello = TlsParserTest.buildClientHello("altport.example.com")
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.TLS_RECORD_SPLIT,
            desyncHttps = true,
            splitDelay = 0L
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, hello, isHttps = false)
        assertTrue(ok)
        assertEquals(2, out.chunks.size)
        assertFalse(String(out.chunks[0], Charsets.ISO_8859_1).contains("altport.example.com"))
    }

    @Test
    fun desyncHttpsOffSendsClientHelloUntouched() {
        val hello = TlsParserTest.buildClientHello("example.com")
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.TLS_RECORD_SPLIT,
            desyncHttps = false
        )

        val ok = DpiBypass(settings, sleeper = {}).sendWithBypass(out, hello, isHttps = true)
        assertTrue(ok)
        assertEquals(1, out.chunks.size)
        assertContentEquals(hello, out.combined())
    }

    @Test
    fun detectsIncompleteHttpRequestPrefixesForReassembly() {
        val part1 = "GET /split HTTP/1.".toByteArray(Charsets.ISO_8859_1)
        val part2 = "1\r\nHost: blocked.example.com\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        assertTrue(DpiBypass.isIncompleteHttpRequestPrefix(part1))
        assertTrue(DpiBypass.isIncompleteHttpRequestPrefix("PROP".toByteArray(Charsets.ISO_8859_1)))
        assertTrue(DpiBypass.isIncompleteHttpRequestPrefix("GET / HTTP/1.1\r\n".toByteArray(Charsets.ISO_8859_1)))
        assertFalse(DpiBypass.isIncompleteHttpRequestPrefix("GET / HTTP/1.1\r\nHost: example.com\r\n".toByteArray(Charsets.ISO_8859_1)))
        assertFalse(DpiBypass.isIncompleteHttpRequestPrefix("SSH-2.0-OpenSSH_9.0\r\n".toByteArray(Charsets.ISO_8859_1)))
        assertFalse(DpiBypass.isIncompleteHttpRequestPrefix(TlsParserTest.buildClientHello("example.com")))

        val combined = part1 + part2
        assertFalse(DpiBypass.isIncompleteHttpRequestPrefix(combined))
        val out = RecordingOutputStream()
        val settings = DpiSettings(
            desyncMethod = DesyncMethod.SPLIT,
            desyncHttp = true,
            mixHostCase = true,
            splitDelay = 0L
        )
        assertTrue(DpiBypass(settings, sleeper = {}).sendWithBypass(out, combined, isHttps = false))
        assertEquals(2, out.chunks.size)
        assertTrue(String(out.combined(), Charsets.ISO_8859_1).contains("hoSt: blocked.example.com"))
        assertFalse(String(out.chunks[0], Charsets.ISO_8859_1).contains("blocked.example.com"))
        assertFalse(String(out.chunks[1], Charsets.ISO_8859_1).contains("blocked.example.com"))
    }
}
