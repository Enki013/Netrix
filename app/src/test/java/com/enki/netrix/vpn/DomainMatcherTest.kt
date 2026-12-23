package com.enki.netrix.vpn

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DomainMatcherTest {
    @Test
    fun matchesExactDomainAndSubdomainsOnly() {
        val whitelist = setOf("google.com", "play.google.com")

        assertTrue(DomainMatcher.isWhitelisted("google.com", whitelist))
        assertTrue(DomainMatcher.isWhitelisted("www.google.com", whitelist))
        assertTrue(DomainMatcher.isWhitelisted("play.google.com", whitelist))
        assertTrue(DomainMatcher.isWhitelisted("sub.play.google.com", whitelist))

        assertFalse(DomainMatcher.isWhitelisted("evilgoogle.com", whitelist))
        assertFalse(DomainMatcher.isWhitelisted("google.com.evil.test", whitelist))
        assertFalse(DomainMatcher.isWhitelisted("", whitelist))
    }

    @Test
    fun validatesWhitelistEntryUtf8ByteLimitAndNormalization() {
        assertTrue(DomainMatcher.isValidEntry("a".repeat(DomainMatcher.MAX_ENTRY_BYTES)))
        assertFalse(DomainMatcher.isValidEntry("a".repeat(DomainMatcher.MAX_ENTRY_BYTES + 1)))
        assertFalse(DomainMatcher.isValidEntry(""))

        // Multi-byte UTF-8: 128 * 2-byte chars = 256 bytes (rejected by daemon limit).
        assertFalse(DomainMatcher.isValidEntry("ğ".repeat(128)))
        assertTrue(DomainMatcher.isValidEntry("ğ".repeat(127)))

        assertTrue(DomainMatcher.normalizeEntry("  https://www.example.com/. ") == "example.com")
    }
}
