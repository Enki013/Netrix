package com.enki.netrix.native

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.util.Log
import com.enki.netrix.data.DpiSettings
import com.enki.netrix.vpn.LogManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

enum class PrivateDnsMode {
    OFF,
    OPPORTUNISTIC,
    HOSTNAME,
    UNSET,
    UNKNOWN
}

data class SystemPrivateDnsState(
    val mode: PrivateDnsMode,
    val rawMode: String?,
    val specifier: String?
) {
    val isStrictHostnameActive: Boolean
        get() = mode == PrivateDnsMode.HOSTNAME && !specifier.isNullOrBlank()
}

data class RootDnsBackup(
    val managedActive: Boolean = false,
    val appliedHostname: String? = null,
    val originalMode: String? = null,
    val originalSpecifier: String? = null
)

sealed class RootDnsStatus {
    data class UserConfigured(val hostname: String) : RootDnsStatus()
    data class AutoManaged(val hostname: String) : RootDnsStatus()
    data class ReadyAutoOnConnect(
        val targetHostname: String,
        val currentMode: PrivateDnsMode
    ) : RootDnsStatus()
    data class WarningNotProtected(val currentMode: PrivateDnsMode) : RootDnsStatus()
    data class ApplyFailed(val targetHostname: String, val reason: String) : RootDnsStatus()
    data object UnsupportedAndroidVersion : RootDnsStatus()
}

interface SystemPrivateDnsBackend {
    fun readState(): SystemPrivateDnsState
    fun applyHostname(hostname: String): CommandResult
    fun restore(originalMode: String?, originalSpecifier: String?): CommandResult
}

interface RootDnsBackupStore {
    fun load(): RootDnsBackup
    fun save(backup: RootDnsBackup)
    fun clear()
}

/**
 * Pure-Kotlin state machine for Root-mode Private DNS (DoT) backup, apply,
 * drift handling, and restore. Kept free of android.* imports for JVM tests.
 */
class RootDnsController(
    private val backend: SystemPrivateDnsBackend,
    private val backupStore: RootDnsBackupStore,
    private val sdkInt: Int,
    private val onLogInfo: (String) -> Unit = {},
    private val onLogWarn: (String) -> Unit = {},
    initialLastApplyError: String? = null
) {
    private var lastApplyError: String? = initialLastApplyError

    fun evaluateStatus(settings: DpiSettings, isServiceRunning: Boolean): RootDnsStatus {
        if (sdkInt < MIN_PRIVATE_DNS_SDK) {
            return RootDnsStatus.UnsupportedAndroidVersion
        }

        val system = backend.readState()
        val backup = backupStore.load()
        val target = RootDnsManager.targetHostnameFor(settings)

        if (lastApplyError != null && isServiceRunning && settings.useDoh && !system.isStrictHostnameActive) {
            return RootDnsStatus.ApplyFailed(target, lastApplyError!!)
        }

        return if (system.isStrictHostnameActive) {
            if (backup.managedActive && system.specifier.equals(backup.appliedHostname, ignoreCase = true)) {
                RootDnsStatus.AutoManaged(system.specifier!!)
            } else {
                RootDnsStatus.UserConfigured(system.specifier!!)
            }
        } else {
            if (settings.useDoh && !isServiceRunning) {
                RootDnsStatus.ReadyAutoOnConnect(target, system.mode)
            } else {
                RootDnsStatus.WarningNotProtected(system.mode)
            }
        }
    }

    fun applyIfNeeded(settings: DpiSettings): RootDnsStatus {
        lastApplyError = null

        if (sdkInt < MIN_PRIVATE_DNS_SDK) {
            return RootDnsStatus.UnsupportedAndroidVersion
        }

        if (!settings.useDoh) {
            restoreIfManaged(settings, isServiceRunning = true)
            return evaluateStatus(settings, isServiceRunning = true)
        }

        val target = RootDnsManager.targetHostnameFor(settings)
        val current = backend.readState()
        val backup = backupStore.load()

        if (backup.managedActive) {
            if (current.isStrictHostnameActive &&
                !current.specifier.equals(backup.appliedHostname, ignoreCase = true)
            ) {
                // User manually changed Private DNS to another hostname; respect it.
                backupStore.clear()
                onLogInfo("Private DNS changed externally to ${current.specifier}; preserving user setting")
                return RootDnsStatus.UserConfigured(current.specifier!!)
            }

            if (current.isStrictHostnameActive &&
                current.specifier.equals(target, ignoreCase = true)
            ) {
                return RootDnsStatus.AutoManaged(target)
            }

            // Provider changed or mode drifted: preserve original pre-Netrix backup.
            backupStore.save(backup.copy(managedActive = true, appliedHostname = target))
            val res = backend.applyHostname(target)
            val after = backend.readState()
            return if (res.success && after.isStrictHostnameActive &&
                after.specifier.equals(target, ignoreCase = true)
            ) {
                onLogInfo("Private DNS updated to $target")
                RootDnsStatus.AutoManaged(target)
            } else {
                if (after.isStrictHostnameActive &&
                    after.specifier.equals(backup.appliedHostname, ignoreCase = true)
                ) {
                    backupStore.save(backup)
                }
                val reason = buildFailureReason(res, after)
                lastApplyError = reason
                onLogWarn("Failed to update Private DNS to $target: $reason")
                RootDnsStatus.ApplyFailed(target, reason)
            }
        }

        if (current.isStrictHostnameActive) {
            onLogInfo("Keeping user-configured Private DNS: ${current.specifier}")
            return RootDnsStatus.UserConfigured(current.specifier!!)
        }

        // Persist backup BEFORE modifying system settings for crash safety.
        backupStore.save(
            RootDnsBackup(
                managedActive = true,
                appliedHostname = target,
                originalMode = current.rawMode,
                originalSpecifier = current.specifier
            )
        )

        val res = backend.applyHostname(target)
        val after = backend.readState()
        return if (res.success && after.isStrictHostnameActive &&
            after.specifier.equals(target, ignoreCase = true)
        ) {
            onLogInfo("Auto Private DNS enabled: $target")
            RootDnsStatus.AutoManaged(target)
        } else {
            if (!after.isStrictHostnameActive) {
                backupStore.clear()
            }
            val reason = buildFailureReason(res, after)
            lastApplyError = reason
            onLogWarn("Failed to enable Auto Private DNS ($target): $reason")
            RootDnsStatus.ApplyFailed(target, reason)
        }
    }

    fun restoreIfManaged(settings: DpiSettings, isServiceRunning: Boolean = false): RootDnsStatus {
        lastApplyError = null

        val backup = backupStore.load()
        if (!backup.managedActive) {
            return evaluateStatus(settings, isServiceRunning)
        }

        val current = backend.readState()
        if (!current.isStrictHostnameActive ||
            !current.specifier.equals(backup.appliedHostname, ignoreCase = true)
        ) {
            // User changed Private DNS externally; clear backup without overwriting.
            backupStore.clear()
            onLogInfo("Private DNS changed externally; skipped automatic restore")
            return evaluateStatus(settings, isServiceRunning)
        }

        val res = backend.restore(backup.originalMode, backup.originalSpecifier)
        if (res.success) {
            backupStore.clear()
            onLogInfo("Original Private DNS restored")
        } else {
            val reason = res.error.ifBlank { res.output }.ifBlank { "exit=${res.exitCode}" }
            onLogWarn("Failed to restore Private DNS: $reason")
        }

        return evaluateStatus(settings, isServiceRunning)
    }

    private fun buildFailureReason(result: CommandResult, after: SystemPrivateDnsState): String {
        return result.error
            .ifBlank { result.output }
            .ifBlank { "verify failed (${after.rawMode ?: "null"})" }
    }

    companion object {
        const val MIN_PRIVATE_DNS_SDK = 28
    }
}

/**
 * Android wrapper for automatic Root-mode Private DNS (DoT) management.
 * UI reads use Settings.Global directly (no su prompts); writes go through root.
 */
object RootDnsManager {
    private const val TAG = "RootDnsManager"
    private const val PREFS_NAME = "root_dns_prefs"
    private const val KEY_MANAGED_ACTIVE = "managed_active"
    private const val KEY_APPLIED_HOSTNAME = "applied_hostname"
    private const val KEY_ORIGINAL_MODE = "original_mode"
    private const val KEY_ORIGINAL_SPECIFIER = "original_specifier"

    const val DOT_CLOUDFLARE = "one.one.one.one"
    const val DOT_ADGUARD = "dns.adguard-dns.com"
    const val DOT_CONTROLD = "p0.freedns.controld.com"
    const val DOT_GOOGLE = "dns.google"

    const val KEY_PRIVATE_DNS_MODE = "private_dns_mode"
    const val KEY_PRIVATE_DNS_SPECIFIER = "private_dns_specifier"

    private val SAFE_HOSTNAME_REGEX = Regex("^[a-zA-Z0-9.-]{1,253}$")
    private val SAFE_MODE_VALUES = setOf("off", "opportunistic", "hostname")

    private val dnsMutex = Mutex()
    private val _status = MutableStateFlow<RootDnsStatus>(
        RootDnsStatus.ReadyAutoOnConnect(DOT_CLOUDFLARE, PrivateDnsMode.UNSET)
    )
    val status: StateFlow<RootDnsStatus> = _status.asStateFlow()

    @Volatile
    private var lastApplyError: String? = null

    fun targetHostnameFor(customDnsEnabled: Boolean, customDns: String): String {
        if (!customDnsEnabled) return DOT_CLOUDFLARE
        return when (customDns.trim()) {
            "94.140.14.14", "94.140.15.15" -> DOT_ADGUARD
            "76.76.2.2", "76.76.10.2" -> DOT_CONTROLD
            "1.1.1.1", "1.0.0.1" -> DOT_CLOUDFLARE
            "8.8.8.8", "8.8.4.4" -> DOT_GOOGLE
            else -> DOT_CLOUDFLARE
        }
    }

    fun targetHostnameFor(settings: DpiSettings): String =
        targetHostnameFor(settings.customDnsEnabled, settings.customDns)

    fun normalizeSettingValue(raw: String?): String? {
        val trimmed = raw?.trim() ?: return null
        if (trimmed.isEmpty() || trimmed.equals("null", ignoreCase = true)) {
            return null
        }
        return trimmed
    }

    fun parseMode(rawMode: String?): PrivateDnsMode {
        return when (normalizeSettingValue(rawMode)?.lowercase()) {
            null -> PrivateDnsMode.UNSET
            "off" -> PrivateDnsMode.OFF
            "opportunistic" -> PrivateDnsMode.OPPORTUNISTIC
            "hostname" -> PrivateDnsMode.HOSTNAME
            else -> PrivateDnsMode.UNKNOWN
        }
    }

    fun isValidHostname(hostname: String): Boolean {
        return SAFE_HOSTNAME_REGEX.matches(hostname) &&
            !hostname.startsWith('.') &&
            !hostname.endsWith('.') &&
            !hostname.startsWith('-')
    }

    fun buildApplyCommand(hostname: String): String? {
        if (!isValidHostname(hostname)) return null
        // Always write specifier BEFORE mode=hostname so ConnectivityService validates immediately.
        return "settings put global $KEY_PRIVATE_DNS_SPECIFIER $hostname && " +
            "settings put global $KEY_PRIVATE_DNS_MODE hostname"
    }

    fun buildRestoreCommand(originalMode: String?, originalSpecifier: String?): String {
        val normMode = normalizeSettingValue(originalMode)
        val normSpec = normalizeSettingValue(originalSpecifier)

        val modeCmd = when {
            normMode == null -> "settings delete global $KEY_PRIVATE_DNS_MODE"
            normMode.lowercase() in SAFE_MODE_VALUES ->
                "settings put global $KEY_PRIVATE_DNS_MODE ${normMode.lowercase()}"
            else -> "settings put global $KEY_PRIVATE_DNS_MODE opportunistic"
        }

        val specCmd = when {
            normSpec == null -> "settings delete global $KEY_PRIVATE_DNS_SPECIFIER"
            isValidHostname(normSpec) ->
                "settings put global $KEY_PRIVATE_DNS_SPECIFIER $normSpec"
            else -> "settings delete global $KEY_PRIVATE_DNS_SPECIFIER"
        }

        return if (normMode.equals("hostname", ignoreCase = true) &&
            normSpec != null && isValidHostname(normSpec)
        ) {
            "$specCmd && $modeCmd"
        } else {
            "$modeCmd && $specCmd"
        }
    }

    fun readSystemState(context: Context): SystemPrivateDnsState {
        return AndroidSystemPrivateDnsBackend(context.applicationContext, allowRootFallback = false)
            .readState()
    }

    fun hasManagedBackup(context: Context): Boolean {
        return SharedPrefsBackupStore(context.applicationContext).load().managedActive
    }

    fun refreshStatus(
        context: Context,
        settings: DpiSettings,
        isServiceRunning: Boolean
    ): RootDnsStatus {
        val appContext = context.applicationContext
        val backend = AndroidSystemPrivateDnsBackend(appContext, allowRootFallback = false)
        val store = SharedPrefsBackupStore(appContext)
        val controller = RootDnsController(
            backend = backend,
            backupStore = store,
            sdkInt = Build.VERSION.SDK_INT,
            initialLastApplyError = lastApplyError
        )
        val next = controller.evaluateStatus(settings, isServiceRunning)
        if (next !is RootDnsStatus.ApplyFailed) {
            lastApplyError = null
        }
        _status.value = next
        return next
    }

    suspend fun applyIfNeeded(context: Context, settings: DpiSettings): RootDnsStatus =
        withContext(Dispatchers.IO) {
            dnsMutex.withLock {
                val appContext = context.applicationContext
                val controller = createRootController(appContext)
                syncStatus(controller.applyIfNeeded(settings))
            }
        }

    suspend fun restoreIfManaged(
        context: Context,
        settings: DpiSettings,
        isServiceRunning: Boolean = false
    ): RootDnsStatus = withContext(Dispatchers.IO) {
        dnsMutex.withLock {
            val appContext = context.applicationContext
            val store = SharedPrefsBackupStore(appContext)
            if (!store.load().managedActive) {
                return@withLock refreshStatus(appContext, settings, isServiceRunning)
            }
            val controller = createRootController(appContext)
            syncStatus(controller.restoreIfManaged(settings, isServiceRunning))
        }
    }

    fun restoreIfManagedSync(context: Context, settings: DpiSettings) {
        val appContext = context.applicationContext
        if (!hasManagedBackup(appContext)) return
        val controller = createRootController(appContext)
        syncStatus(controller.restoreIfManaged(settings, isServiceRunning = false))
    }

    fun openSystemDnsSettings(context: Context) {
        val intents = listOf(
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in intents) {
            try {
                if (context !is Activity) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(intent)
                return
            } catch (e: Exception) {
                Log.w(TAG, "Unable to open settings intent ${intent.action}: ${e.message}")
            }
        }
    }

    private fun createRootController(appContext: Context): RootDnsController {
        return RootDnsController(
            backend = AndroidSystemPrivateDnsBackend(appContext, allowRootFallback = true),
            backupStore = SharedPrefsBackupStore(appContext),
            sdkInt = Build.VERSION.SDK_INT,
            onLogInfo = { msg ->
                Log.i(TAG, msg)
                LogManager.i(msg)
            },
            onLogWarn = { msg ->
                Log.w(TAG, msg)
                LogManager.w(msg)
            }
        )
    }

    private fun syncStatus(next: RootDnsStatus): RootDnsStatus {
        lastApplyError = if (next is RootDnsStatus.ApplyFailed) next.reason else null
        _status.value = next
        return next
    }

    private class AndroidSystemPrivateDnsBackend(
        private val appContext: Context,
        private val allowRootFallback: Boolean
    ) : SystemPrivateDnsBackend {

        override fun readState(): SystemPrivateDnsState {
            return try {
                val resolver = appContext.contentResolver
                val rawMode = normalizeSettingValue(Settings.Global.getString(resolver, KEY_PRIVATE_DNS_MODE))
                val rawSpec = normalizeSettingValue(Settings.Global.getString(resolver, KEY_PRIVATE_DNS_SPECIFIER))
                SystemPrivateDnsState(parseMode(rawMode), rawMode, rawSpec)
            } catch (e: SecurityException) {
                if (allowRootFallback) {
                    readStateViaRoot()
                } else {
                    Log.w(TAG, "Cannot read Private DNS settings without root: ${e.message}")
                    SystemPrivateDnsState(PrivateDnsMode.UNKNOWN, null, null)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to read Private DNS settings: ${e.message}")
                SystemPrivateDnsState(PrivateDnsMode.UNKNOWN, null, null)
            }
        }

        private fun readStateViaRoot(): SystemPrivateDnsState {
            val modeRes = RootHelper.executeAsRoot("settings get global $KEY_PRIVATE_DNS_MODE")
            val specRes = RootHelper.executeAsRoot("settings get global $KEY_PRIVATE_DNS_SPECIFIER")
            val rawMode = if (modeRes.success) normalizeSettingValue(modeRes.output) else null
            val rawSpec = if (specRes.success) normalizeSettingValue(specRes.output) else null
            val mode = if (modeRes.success) parseMode(rawMode) else PrivateDnsMode.UNKNOWN
            return SystemPrivateDnsState(mode, rawMode, rawSpec)
        }

        override fun applyHostname(hostname: String): CommandResult {
            val cmd = buildApplyCommand(hostname)
                ?: return CommandResult(false, -1, "", "Invalid hostname: $hostname")
            return RootHelper.executeAsRoot(cmd)
        }

        override fun restore(originalMode: String?, originalSpecifier: String?): CommandResult {
            val cmd = buildRestoreCommand(originalMode, originalSpecifier)
            return RootHelper.executeAsRoot(cmd)
        }
    }

    private class SharedPrefsBackupStore(appContext: Context) : RootDnsBackupStore {
        private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

        override fun load(): RootDnsBackup {
            return RootDnsBackup(
                managedActive = prefs.getBoolean(KEY_MANAGED_ACTIVE, false),
                appliedHostname = prefs.getString(KEY_APPLIED_HOSTNAME, null),
                originalMode = prefs.getString(KEY_ORIGINAL_MODE, null),
                originalSpecifier = prefs.getString(KEY_ORIGINAL_SPECIFIER, null)
            )
        }

        override fun save(backup: RootDnsBackup) {
            prefs.edit()
                .putBoolean(KEY_MANAGED_ACTIVE, backup.managedActive)
                .putString(KEY_APPLIED_HOSTNAME, backup.appliedHostname)
                .putString(KEY_ORIGINAL_MODE, backup.originalMode)
                .putString(KEY_ORIGINAL_SPECIFIER, backup.originalSpecifier)
                .apply()
        }

        override fun clear() {
            prefs.edit().clear().apply()
        }
    }
}
