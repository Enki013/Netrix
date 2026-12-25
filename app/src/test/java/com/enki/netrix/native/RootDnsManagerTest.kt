package com.enki.netrix.native

import com.enki.netrix.data.DpiSettings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RootDnsManagerTest {

    private class FakeBackend(
        var rawMode: String? = "opportunistic",
        var rawSpecifier: String? = null,
        var applyResult: CommandResult = CommandResult(true, 0, "", ""),
        var restoreResult: CommandResult = CommandResult(true, 0, "", ""),
        var mutateOnApply: Boolean = true
    ) : SystemPrivateDnsBackend {
        val appliedHostnames = mutableListOf<String>()
        val restoreCalls = mutableListOf<Pair<String?, String?>>()

        override fun readState(): SystemPrivateDnsState {
            val mode = RootDnsManager.parseMode(rawMode)
            val normMode = RootDnsManager.normalizeSettingValue(rawMode)
            val normSpec = RootDnsManager.normalizeSettingValue(rawSpecifier)
            return SystemPrivateDnsState(mode, normMode, normSpec)
        }

        override fun applyHostname(hostname: String): CommandResult {
            appliedHostnames.add(hostname)
            if (applyResult.success && mutateOnApply) {
                rawSpecifier = hostname
                rawMode = "hostname"
            }
            return applyResult
        }

        override fun restore(originalMode: String?, originalSpecifier: String?): CommandResult {
            restoreCalls.add(originalMode to originalSpecifier)
            if (restoreResult.success) {
                rawMode = originalMode
                rawSpecifier = originalSpecifier
            }
            return restoreResult
        }
    }

    private class InMemoryBackupStore(
        var backup: RootDnsBackup = RootDnsBackup()
    ) : RootDnsBackupStore {
        var saveCount = 0
        var clearCount = 0

        override fun load(): RootDnsBackup = backup

        override fun save(backup: RootDnsBackup) {
            saveCount++
            this.backup = backup
        }

        override fun clear() {
            clearCount++
            backup = RootDnsBackup()
        }
    }

    @Test
    fun targetHostnameMapsKnownProvidersAndDefaultsToCloudflare() {
        assertEquals(RootDnsManager.DOT_CLOUDFLARE, RootDnsManager.targetHostnameFor(false, "94.140.14.14"))
        assertEquals(RootDnsManager.DOT_ADGUARD, RootDnsManager.targetHostnameFor(true, "94.140.14.14"))
        assertEquals(RootDnsManager.DOT_ADGUARD, RootDnsManager.targetHostnameFor(true, " 94.140.15.15 "))
        assertEquals(RootDnsManager.DOT_CONTROLD, RootDnsManager.targetHostnameFor(true, "76.76.2.2"))
        assertEquals(RootDnsManager.DOT_CONTROLD, RootDnsManager.targetHostnameFor(true, "76.76.10.2"))
        assertEquals(RootDnsManager.DOT_CLOUDFLARE, RootDnsManager.targetHostnameFor(true, "1.1.1.1"))
        assertEquals(RootDnsManager.DOT_CLOUDFLARE, RootDnsManager.targetHostnameFor(true, "1.0.0.1"))
        assertEquals(RootDnsManager.DOT_GOOGLE, RootDnsManager.targetHostnameFor(true, "8.8.8.8"))
        assertEquals(RootDnsManager.DOT_GOOGLE, RootDnsManager.targetHostnameFor(true, "8.8.4.4"))
        assertEquals(RootDnsManager.DOT_CLOUDFLARE, RootDnsManager.targetHostnameFor(true, "208.67.222.222"))
    }

    @Test
    fun normalizeParseAndValidateRejectUnsafeValues() {
        assertNull(RootDnsManager.normalizeSettingValue(null))
        assertNull(RootDnsManager.normalizeSettingValue(""))
        assertNull(RootDnsManager.normalizeSettingValue("   "))
        assertNull(RootDnsManager.normalizeSettingValue("null"))
        assertNull(RootDnsManager.normalizeSettingValue("NULL"))
        assertEquals("dns.adguard.com", RootDnsManager.normalizeSettingValue("  dns.adguard.com  "))

        assertEquals(PrivateDnsMode.UNSET, RootDnsManager.parseMode(null))
        assertEquals(PrivateDnsMode.UNSET, RootDnsManager.parseMode("null"))
        assertEquals(PrivateDnsMode.OFF, RootDnsManager.parseMode("off"))
        assertEquals(PrivateDnsMode.OPPORTUNISTIC, RootDnsManager.parseMode("OPPORTUNISTIC"))
        assertEquals(PrivateDnsMode.HOSTNAME, RootDnsManager.parseMode("hostname"))
        assertEquals(PrivateDnsMode.UNKNOWN, RootDnsManager.parseMode("custom"))

        assertTrue(RootDnsManager.isValidHostname("dns.adguard-dns.com"))
        assertTrue(RootDnsManager.isValidHostname("one.one.one.one"))
        assertFalse(RootDnsManager.isValidHostname(""))
        assertFalse(RootDnsManager.isValidHostname(".example.com"))
        assertFalse(RootDnsManager.isValidHostname("example.com."))
        assertFalse(RootDnsManager.isValidHostname("-bad.com"))
        assertFalse(RootDnsManager.isValidHostname("dns.com;reboot"))
        assertFalse(RootDnsManager.isValidHostname("dns.com && id"))
        assertFalse(RootDnsManager.isValidHostname("\$(id)"))
        assertFalse(RootDnsManager.isValidHostname("dns.com \"x\""))
        assertFalse(RootDnsManager.isValidHostname("dns with space"))
    }

    @Test
    fun applyAndRestoreCommandsPreserveSafeOrdering() {
        assertEquals(
            "settings put global private_dns_specifier one.one.one.one && settings put global private_dns_mode hostname",
            RootDnsManager.buildApplyCommand("one.one.one.one")
        )
        assertNull(RootDnsManager.buildApplyCommand("bad;cmd"))

        assertEquals(
            "settings put global private_dns_mode opportunistic && settings put global private_dns_specifier dns.adguard.com",
            RootDnsManager.buildRestoreCommand("opportunistic", "dns.adguard.com")
        )
        assertEquals(
            "settings delete global private_dns_mode && settings delete global private_dns_specifier",
            RootDnsManager.buildRestoreCommand(null, null)
        )
        assertEquals(
            "settings put global private_dns_specifier dns.adguard.com && settings put global private_dns_mode hostname",
            RootDnsManager.buildRestoreCommand("hostname", "dns.adguard.com")
        )
        assertEquals(
            "settings put global private_dns_mode opportunistic && settings delete global private_dns_specifier",
            RootDnsManager.buildRestoreCommand("weird;mode", "bad\$(spec)")
        )
    }

    @Test
    fun preservesExistingUserConfiguredStrictPrivateDns() {
        val backend = FakeBackend(rawMode = "hostname", rawSpecifier = "dns.adguard.com")
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true)

        val applyStatus = controller.applyIfNeeded(settings)
        assertEquals(RootDnsStatus.UserConfigured("dns.adguard.com"), applyStatus)
        assertTrue(backend.appliedHostnames.isEmpty())
        assertEquals(0, store.saveCount)
        assertFalse(store.backup.managedActive)

        val restoreStatus = controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals(RootDnsStatus.UserConfigured("dns.adguard.com"), restoreStatus)
        assertTrue(backend.restoreCalls.isEmpty())
    }

    @Test
    fun appliesOnOpportunisticWithSavedSpecifierAndRestoresBoth() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = "dns.adguard.com")
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true, customDnsEnabled = false)

        val applied = controller.applyIfNeeded(settings)
        assertEquals(RootDnsStatus.AutoManaged("one.one.one.one"), applied)
        assertEquals(listOf("one.one.one.one"), backend.appliedHostnames)
        assertEquals("hostname", backend.rawMode)
        assertEquals("one.one.one.one", backend.rawSpecifier)
        assertEquals(
            RootDnsBackup(
                managedActive = true,
                appliedHostname = "one.one.one.one",
                originalMode = "opportunistic",
                originalSpecifier = "dns.adguard.com"
            ),
            store.backup
        )

        val restored = controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals(RootDnsStatus.ReadyAutoOnConnect("one.one.one.one", PrivateDnsMode.OPPORTUNISTIC), restored)
        assertEquals(listOf<Pair<String?, String?>>("opportunistic" to "dns.adguard.com"), backend.restoreCalls)
        assertEquals("opportunistic", backend.rawMode)
        assertEquals("dns.adguard.com", backend.rawSpecifier)
        assertFalse(store.backup.managedActive)
    }

    @Test
    fun unsetOriginalsRestoreCleanlyWithNulls() {
        val backend = FakeBackend(rawMode = "null", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true, customDnsEnabled = true, customDns = "94.140.14.14")

        val applied = controller.applyIfNeeded(settings)
        assertEquals(RootDnsStatus.AutoManaged("dns.adguard-dns.com"), applied)
        assertNull(store.backup.originalMode)
        assertNull(store.backup.originalSpecifier)

        controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals(listOf<Pair<String?, String?>>(null to null), backend.restoreCalls)
        assertFalse(store.backup.managedActive)
    }

    @Test
    fun providerChangePreservesOriginalBackup() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)

        val cloudflare = DpiSettings(useRootMode = true, useDoh = true, customDnsEnabled = false)
        assertEquals(RootDnsStatus.AutoManaged("one.one.one.one"), controller.applyIfNeeded(cloudflare))

        val adguard = cloudflare.copy(customDnsEnabled = true, customDns = "94.140.14.14")
        assertEquals(RootDnsStatus.AutoManaged("dns.adguard-dns.com"), controller.applyIfNeeded(adguard))
        assertEquals("dns.adguard-dns.com", backend.rawSpecifier)
        assertEquals("opportunistic", store.backup.originalMode)
        assertNull(store.backup.originalSpecifier)
        assertEquals("dns.adguard-dns.com", store.backup.appliedHostname)
    }

    @Test
    fun disablingUseDohWhileRunningRestoresOriginalDns() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)

        val enabled = DpiSettings(useRootMode = true, useDoh = true)
        assertEquals(RootDnsStatus.AutoManaged("one.one.one.one"), controller.applyIfNeeded(enabled))

        val disabled = enabled.copy(useDoh = false)
        val status = controller.applyIfNeeded(disabled)
        assertEquals(RootDnsStatus.WarningNotProtected(PrivateDnsMode.OPPORTUNISTIC), status)
        assertEquals("opportunistic", backend.rawMode)
        assertNull(backend.rawSpecifier)
        assertFalse(store.backup.managedActive)
    }

    @Test
    fun externalModificationSkipsRestoreAndClearsBackup() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true)

        controller.applyIfNeeded(settings)

        // Case 1: user switches to their own hostname externally
        backend.rawMode = "hostname"
        backend.rawSpecifier = "dns.quad9.net"
        val afterManualHost = controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals(RootDnsStatus.UserConfigured("dns.quad9.net"), afterManualHost)
        assertTrue(backend.restoreCalls.isEmpty())
        assertEquals("dns.quad9.net", backend.rawSpecifier)
        assertFalse(store.backup.managedActive)

        // Case 2: user turns Private DNS off externally
        controller.applyIfNeeded(settings.copy(useDoh = true))
        backend.rawMode = "off"
        backend.rawSpecifier = null
        val afterManualOff = controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals(RootDnsStatus.ReadyAutoOnConnect("one.one.one.one", PrivateDnsMode.OFF), afterManualOff)
        assertTrue(backend.restoreCalls.isEmpty())
        assertEquals("off", backend.rawMode)
        assertFalse(store.backup.managedActive)
    }

    @Test
    fun crashRecoveryPreservesOriginalBackupAndRestoresIt() {
        val backend = FakeBackend(rawMode = "hostname", rawSpecifier = "one.one.one.one")
        val store = InMemoryBackupStore(
            RootDnsBackup(
                managedActive = true,
                appliedHostname = "one.one.one.one",
                originalMode = "off",
                originalSpecifier = null
            )
        )
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true)

        assertEquals(RootDnsStatus.AutoManaged("one.one.one.one"), controller.applyIfNeeded(settings))
        assertTrue(backend.appliedHostnames.isEmpty())
        assertEquals("off", store.backup.originalMode)

        controller.restoreIfManaged(settings, isServiceRunning = false)
        assertEquals("off", backend.rawMode)
        assertNull(backend.rawSpecifier)
        assertFalse(store.backup.managedActive)
    }

    @Test
    fun applyFailureReturnsApplyFailedAndClearsBackupWhenUnchanged() {
        val backend = FakeBackend(
            rawMode = "opportunistic",
            rawSpecifier = null,
            applyResult = CommandResult(false, 1, "", "permission denied")
        )
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)
        val settings = DpiSettings(useRootMode = true, useDoh = true)

        val status = controller.applyIfNeeded(settings)
        val failed = assertIs<RootDnsStatus.ApplyFailed>(status)
        assertEquals("one.one.one.one", failed.targetHostname)
        assertEquals("permission denied", failed.reason)
        assertFalse(store.backup.managedActive)
        assertEquals(failed, controller.evaluateStatus(settings, isServiceRunning = true))
    }

    @Test
    fun unsupportedAndroidVersionSkipsBackendWrites() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 27)
        val settings = DpiSettings(useRootMode = true, useDoh = true)

        assertEquals(RootDnsStatus.UnsupportedAndroidVersion, controller.applyIfNeeded(settings))
        assertEquals(RootDnsStatus.UnsupportedAndroidVersion, controller.evaluateStatus(settings, isServiceRunning = false))
        assertTrue(backend.appliedHostnames.isEmpty())
        assertEquals(0, store.saveCount)
    }

    @Test
    fun evaluateStatusCoversAllStates() {
        val backend = FakeBackend(rawMode = "opportunistic", rawSpecifier = null)
        val store = InMemoryBackupStore()
        val controller = RootDnsController(backend, store, sdkInt = 35)

        assertEquals(
            RootDnsStatus.ReadyAutoOnConnect("one.one.one.one", PrivateDnsMode.OPPORTUNISTIC),
            controller.evaluateStatus(DpiSettings(useRootMode = true, useDoh = true), isServiceRunning = false)
        )
        assertEquals(
            RootDnsStatus.WarningNotProtected(PrivateDnsMode.OPPORTUNISTIC),
            controller.evaluateStatus(DpiSettings(useRootMode = true, useDoh = false), isServiceRunning = false)
        )
        assertEquals(
            RootDnsStatus.WarningNotProtected(PrivateDnsMode.OPPORTUNISTIC),
            controller.evaluateStatus(DpiSettings(useRootMode = true, useDoh = true), isServiceRunning = true)
        )

        backend.rawMode = "hostname"
        backend.rawSpecifier = "one.one.one.one"
        store.backup = RootDnsBackup(managedActive = true, appliedHostname = "one.one.one.one")
        assertEquals(
            RootDnsStatus.AutoManaged("one.one.one.one"),
            controller.evaluateStatus(DpiSettings(useRootMode = true, useDoh = true), isServiceRunning = true)
        )

        backend.rawSpecifier = "dns.adguard.com"
        assertEquals(
            RootDnsStatus.UserConfigured("dns.adguard.com"),
            controller.evaluateStatus(DpiSettings(useRootMode = true, useDoh = true), isServiceRunning = true)
        )
    }
}
