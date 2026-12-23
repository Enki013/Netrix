package com.enki.netrix.vpn

import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TlsParserTest {

    companion object {
        fun buildClientHello(
            hostname: String,
            keyShareSize: Int = 0,
            trailingBytes: ByteArray = ByteArray(0)
        ): ByteArray {
            val extensions = ByteArrayOutputStream()
            if (keyShareSize > 0) {
                extensions.write(0x00)
                extensions.write(0x33) // key_share extension
                extensions.write((keyShareSize ushr 8) and 0xFF)
                extensions.write(keyShareSize and 0xFF)
                extensions.write(ByteArray(keyShareSize) { (it and 0xFF).toByte() })
            }

            val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
            val sniListLen = 3 + hostBytes.size
            val sniExtLen = 2 + sniListLen
            extensions.write(0x00)
            extensions.write(0x00) // server_name extension
            extensions.write((sniExtLen ushr 8) and 0xFF)
            extensions.write(sniExtLen and 0xFF)
            extensions.write((sniListLen ushr 8) and 0xFF)
            extensions.write(sniListLen and 0xFF)
            extensions.write(0x00) // host_name
            extensions.write((hostBytes.size ushr 8) and 0xFF)
            extensions.write(hostBytes.size and 0xFF)
            extensions.write(hostBytes)

            val extBytes = extensions.toByteArray()

            val body = ByteArrayOutputStream()
            body.write(0x03); body.write(0x03) // legacy_version TLS 1.2
            body.write(ByteArray(32) { 0x42 }) // random
            body.write(0x00) // session_id len
            body.write(0x00); body.write(0x02) // cipher_suites len
            body.write(0x13); body.write(0x01) // TLS_AES_128_GCM_SHA256
            body.write(0x01); body.write(0x00) // compression_methods
            body.write((extBytes.size ushr 8) and 0xFF)
            body.write(extBytes.size and 0xFF)
            body.write(extBytes)

            val bodyBytes = body.toByteArray()
            val handshake = ByteArrayOutputStream()
            handshake.write(0x01) // ClientHello
            handshake.write((bodyBytes.size ushr 16) and 0xFF)
            handshake.write((bodyBytes.size ushr 8) and 0xFF)
            handshake.write(bodyBytes.size and 0xFF)
            handshake.write(bodyBytes)

            val handshakeBytes = handshake.toByteArray()
            val record = ByteArrayOutputStream()
            record.write(0x16) // Handshake
            record.write(0x03); record.write(0x01) // TLS 1.0 record header
            record.write((handshakeBytes.size ushr 8) and 0xFF)
            record.write(handshakeBytes.size and 0xFF)
            record.write(handshakeBytes)
            record.write(trailingBytes)
            return record.toByteArray()
        }
    }

    @Test
    fun extractsSniFromStandardClientHello() {
        val hello = buildClientHello("blocked.example.com")
        assertTrue(TlsParser.isTlsClientHello(hello))
        assertEquals(hello.size, TlsParser.getTlsRecordTotalLength(hello))

        val sni = TlsParser.findSni(hello)
        assertNotNull(sni)
        assertEquals("blocked.example.com", sni.hostname)
        assertEquals(
            "blocked.example.com",
            String(hello, sni.startOffset, sni.length, Charsets.US_ASCII)
        )
    }

    @Test
    fun extractsSniFromLargePostQuantumClientHello() {
        val hello = buildClientHello("discord.com", keyShareSize = 1216)
        assertTrue(hello.size > 1280)

        val sni = TlsParser.findSni(hello)
        assertNotNull(sni)
        assertEquals("discord.com", sni.hostname)
        assertTrue(sni.startOffset > 1200)
    }

    @Test
    fun splitsCompleteTlsRecordInsideSniAndPreservesTrailingBytes() {
        val trailing = byteArrayOf(0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
        val hostname = "www.wikipedia.org"
        val hello = buildClientHello(hostname, trailingBytes = trailing)
        val sni = assertNotNull(TlsParser.findSni(hello))
        val splitPos = sni.startOffset + sni.length / 2

        val (rec1, rec2) = assertNotNull(TlsParser.splitTlsRecord(hello, splitPos))

        assertEquals(0x16.toByte(), rec1[0])
        assertEquals(0x03.toByte(), rec1[1])
        assertEquals(0x01.toByte(), rec1[2])
        val len1 = ((rec1[3].toInt() and 0xFF) shl 8) or (rec1[4].toInt() and 0xFF)
        assertEquals(rec1.size - 5, len1)

        assertEquals(0x16.toByte(), rec2[0])
        assertEquals(0x03.toByte(), rec2[1])
        assertEquals(0x01.toByte(), rec2[2])
        val len2 = ((rec2[3].toInt() and 0xFF) shl 8) or (rec2[4].toInt() and 0xFF)
        assertEquals(hello.size - trailing.size - splitPos, len2)
        assertEquals(5 + len2 + trailing.size, rec2.size)

        val reassembledHandshake = rec1.copyOfRange(5, rec1.size) + rec2.copyOfRange(5, 5 + len2)
        val originalHandshake = hello.copyOfRange(5, hello.size - trailing.size)
        assertContentEquals(originalHandshake, reassembledHandshake)
        assertContentEquals(trailing, rec2.copyOfRange(5 + len2, rec2.size))

        val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
        assertFalse(rec1.decodeToString().contains(hostname))
        assertFalse(rec2.decodeToString().contains(hostname))
        assertTrue(reassembledHandshake.decodeToString().contains(hostBytes.decodeToString()))
    }

    @Test
    fun returnsNullWhenRecordIsTruncatedOrNotTls() {
        val full = buildClientHello("example.com")
        val truncated = full.copyOfRange(0, full.size - 1)
        assertNull(TlsParser.splitTlsRecord(truncated, 10))
        assertNull(TlsParser.getTlsRecordTotalLength("GET / HTTP/1.1\r\n\r\n".toByteArray()))
        assertFalse(TlsParser.isTlsClientHello("GET / HTTP/1.1\r\n\r\n".toByteArray()))
    }
}
