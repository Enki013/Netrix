package com.enki.netrix.data

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DpiSettingsTest {
    @Test
    fun vpnModeDesyncPreferenceNormalizesStreamUnsafeMethods() {
        assertEquals(DesyncMethod.TLS_RECORD_SPLIT, DesyncMethod.fromVpnPreference("TLS_RECORD_SPLIT"))
        assertEquals(DesyncMethod.SPLIT, DesyncMethod.fromVpnPreference("SPLIT"))
        assertEquals(DesyncMethod.DISORDER, DesyncMethod.fromVpnPreference("DISORDER"))
        assertEquals(DesyncMethod.SPLIT, DesyncMethod.fromVpnPreference("SPLIT_REVERSE"))
        assertEquals(DesyncMethod.SPLIT, DesyncMethod.fromVpnPreference("DISORDER_REVERSE"))
        assertEquals(DesyncMethod.TLS_RECORD_SPLIT, DesyncMethod.fromVpnPreference("FAKE"))
        assertEquals(DesyncMethod.TLS_RECORD_SPLIT, DesyncMethod.fromVpnPreference("GECIT_FAKE"))
    }

    @Test
    fun rootModeDesyncPreferencePreservesPacketLevelMethods() {
        assertEquals(DesyncMethod.SPLIT_REVERSE, DesyncMethod.fromRootPreference("SPLIT_REVERSE"))
        assertEquals(DesyncMethod.DISORDER, DesyncMethod.fromRootPreference("DISORDER"))
        assertEquals(DesyncMethod.DISORDER_REVERSE, DesyncMethod.fromRootPreference("DISORDER_REVERSE"))
        assertEquals(DesyncMethod.GECIT_FAKE, DesyncMethod.fromRootPreference("GECIT_FAKE"))
    }

    @Test
    fun forRootDaemonMapsVpnOnlyMethods() {
        assertEquals(DesyncMethod.SPLIT, DesyncMethod.TLS_RECORD_SPLIT.forRootDaemon())
        assertEquals(DesyncMethod.FAKE, DesyncMethod.FAKE.forRootDaemon())
        assertEquals(DesyncMethod.SPLIT, DesyncMethod.SPLIT.forRootDaemon())
        assertEquals(DesyncMethod.DISORDER, DesyncMethod.DISORDER.forRootDaemon())
        assertEquals(DesyncMethod.SPLIT_REVERSE, DesyncMethod.SPLIT_REVERSE.forRootDaemon())
        assertEquals(DesyncMethod.DISORDER_REVERSE, DesyncMethod.DISORDER_REVERSE.forRootDaemon())
        assertEquals(DesyncMethod.GECIT_FAKE, DesyncMethod.GECIT_FAKE.forRootDaemon())
    }

    @Test
    fun nfqueueSettingsSerializesWhitelistAndEscapesJson() {
        val json = com.enki.netrix.native.NfqueueSettings(
            method = "FAKE",
            fakeTtl = 4,
            whitelist = setOf("sub.example.com.", "a\"b\\c.test")
        ).toJson()

        assertTrue(json.contains("\"method\":\"FAKE\""))
        assertTrue(json.contains("\"fake_ttl\":4"))
        assertTrue(json.contains("\"whitelist\":[\"a\\\"b\\\\c.test\",\"sub.example.com\"]"))
    }

    @Test
    fun defaultWhitelistKeepsCoreAndroidServicesAndExcludesUserSites() {
        val defaults = DpiSettings.DEFAULT_WHITELIST
        assertTrue("googleapis.com" in defaults)
        assertTrue("gstatic.com" in defaults)
        assertTrue("gvt1.com" in defaults)
        assertTrue("play.google.com" in defaults)
        assertTrue("android.com" in defaults)

        assertFalse("google.com" in defaults)
        assertFalse("googleusercontent.com" in defaults)
        assertFalse("youtube.com" in defaults)
        assertFalse("googlevideo.com" in defaults)
        assertFalse("ytimg.com" in defaults)
        assertFalse("ggpht.com" in defaults)
        assertFalse("cloudflare.com" in defaults)
        assertFalse("facebook.com" in defaults)
        assertFalse("fbcdn.net" in defaults)
        assertFalse("instagram.com" in defaults)
        assertFalse("cdninstagram.com" in defaults)
        assertFalse("whatsapp.net" in defaults)
    }

    @Test
    fun defaultVpnSettingsEnableModernBypassAndDoh() {
        val defaults = DpiSettings()
        assertEquals(true, defaults.desyncHttps)
        assertEquals(DesyncMethod.TLS_RECORD_SPLIT, defaults.desyncMethod)
        assertEquals(true, defaults.useDoh)
        assertEquals(10L, defaults.splitDelay)
        assertEquals(4, defaults.fakeTtl)
    }

    @Test
    fun defaultVpnDisallowedPackagesContainOnlyCoreSystemApps() {
        assertEquals(
            setOf("com.google.android.gms", "com.android.vending"),
            DpiSettings.DEFAULT_DISALLOWED_VPN_PACKAGES
        )
    }
}
