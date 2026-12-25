package com.enki.netrix.vpn

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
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
    fun sanitizeAndValidateWhitelistEnforceDaemonLimits() {
        assertEquals("example.com", DomainMatcher.sanitizeWhitelistEntry("  HTTPS://www.example.com/path/to?a=1.  "))
        assertEquals("sub.example.org", DomainMatcher.sanitizeWhitelistEntry("http://sub.example.org."))

        assertEquals(
            DomainMatcher.WhitelistValidationError.EMPTY,
            DomainMatcher.validateWhitelistEntry("", existingCount = 0)
        )
        assertEquals(
            DomainMatcher.WhitelistValidationError.INVALID_CHARS,
            DomainMatcher.validateWhitelistEntry("bad domain.com", existingCount = 0)
        )
        assertEquals(
            DomainMatcher.WhitelistValidationError.INVALID_CHARS,
            DomainMatcher.validateWhitelistEntry("bad\tdomain.com", existingCount = 0)
        )

        val exactly255 = "a".repeat(255)
        val tooLong256 = "a".repeat(256)
        assertNull(DomainMatcher.validateWhitelistEntry(exactly255, existingCount = 0))
        assertEquals(
            DomainMatcher.WhitelistValidationError.TOO_LONG,
            DomainMatcher.validateWhitelistEntry(tooLong256, existingCount = 0)
        )

        // Multi-byte UTF-8: 130 'ü' chars = 260 UTF-8 bytes > 255 byte daemon limit.
        val multiByteTooLong = "ü".repeat(130)
        assertEquals(
            DomainMatcher.WhitelistValidationError.TOO_LONG,
            DomainMatcher.validateWhitelistEntry(multiByteTooLong, existingCount = 0)
        )

        assertEquals(
            DomainMatcher.WhitelistValidationError.TOO_MANY_ENTRIES,
            DomainMatcher.validateWhitelistEntry("new.example.com", existingCount = DomainMatcher.MAX_WHITELIST_ENTRIES)
        )
        assertNull(
            DomainMatcher.validateWhitelistEntry(
                "edited.example.com",
                existingCount = DomainMatcher.MAX_WHITELIST_ENTRIES,
                isEditingExisting = true
            )
        )

        val cleaned = DomainMatcher.sanitizeWhitelistSet(
            setOf("https://www.ok.example.com/x.", tooLong256, "bad host.com", "", multiByteTooLong, "ok.example.com")
        )
        assertEquals(setOf("ok.example.com"), cleaned)
    }
}
