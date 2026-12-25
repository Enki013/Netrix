package com.enki.netrix.native

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import com.enki.netrix.MainActivity
import com.enki.netrix.R
import com.enki.netrix.data.DpiSettings
import com.enki.netrix.data.SettingsRepository
import com.enki.netrix.vpn.BypassVpnService
import com.enki.netrix.vpn.LogManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Foreground service for NFQUEUE-based DPI bypass.
 * Requires ROOT access to function.
 * 
 * Uses a standalone daemon running as root to bypass SELinux restrictions.
 * The daemon handles NFQUEUE operations, while this service manages the daemon
 * and provides the UI/notification.
 */
class NfqueueService : Service() {
    
    companion object {
        private const val TAG = "NfqueueService"
        private const val NOTIFICATION_ID = 2
        private const val CHANNEL_ID = "nfqueue_channel"
        
        const val ACTION_START = "com.enki.netrix.NFQUEUE_START"
        const val ACTION_STOP = "com.enki.netrix.NFQUEUE_STOP"
        const val ACTION_RELOAD_SETTINGS = "com.enki.netrix.NFQUEUE_RELOAD"
        
        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _stats = MutableStateFlow(RootStats())
        val stats: StateFlow<RootStats> = _stats.asStateFlow()

        private val _lastError = MutableStateFlow<String?>(null)
        val lastError: StateFlow<String?> = _lastError.asStateFlow()
        
        private var _settings: DpiSettings = DpiSettings()
        val settings: DpiSettings get() = _settings
        
        /**
         * Check if device is rooted and daemon is available
         */
        fun isAvailable(): Boolean {
            return RootHelper.hasSuBinary() && DaemonController.isAvailable()
        }
        
        /**
         * Start the service
         */
        fun start(context: Context) {
            BypassVpnService.stop(context)

            val intent = Intent(context, NfqueueService::class.java).apply {
                action = ACTION_START
            }
            
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
        
        /**
         * Stop the service
         */
        fun stop(context: Context) {
            val intent = Intent(context, NfqueueService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
        
        /**
         * Reload settings
         */
        fun reloadSettings(context: Context) {
            if (_isRunning.value) {
                val intent = Intent(context, NfqueueService::class.java).apply {
                    action = ACTION_RELOAD_SETTINGS
                }
                context.startService(intent)
            }
        }

        /**
         * Clear the last Root-mode error displayed in the UI.
         */
        fun clearLastError() {
            _lastError.value = null
        }
    }
    
    private val stateLock = Any()
    private val lifecycleMutex = Mutex()
    private var sessionGeneration = 0L
    private var lastStartId = -1
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var statusJob: Job? = null
    private var reloadJob: Job? = null
    
    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }
    
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        synchronized(stateLock) {
            lastStartId = startId
        }
        return when (intent?.action) {
            ACTION_START -> {
                serviceScope.launch {
                    startNfqueue(startId)
                }
                START_STICKY
            }
            ACTION_STOP -> {
                serviceScope.launch {
                    stopNfqueue(startId)
                }
                START_NOT_STICKY
            }
            ACTION_RELOAD_SETTINGS -> {
                synchronized(stateLock) {
                    reloadJob?.cancel()
                    reloadJob = serviceScope.launch {
                        reloadSettingsInternal()
                    }
                }
                START_STICKY
            }
            else -> START_NOT_STICKY
        }
    }
    
    override fun onBind(intent: Intent?): IBinder? = null
    
    override fun onDestroy() {
        synchronized(stateLock) {
            sessionGeneration++
            _isRunning.value = false
            _lastError.value = null
            reloadJob?.cancel()
            reloadJob = null
            statusJob?.cancel()
            statusJob = null
        }
        serviceScope.cancel()
        runBlocking(Dispatchers.IO) {
            withTimeoutOrNull(5_000) {
                // Always attempt daemon cleanup on service teardown, even if the
                // UI state never reached "running" during a failed startup.
                runCatching { DaemonController.stopNfqueue() }
                runCatching { DaemonController.stopDaemon() }
                runCatching { RootDnsManager.restoreIfManagedSync(this@NfqueueService, _settings) }
            }
        }
        super.onDestroy()
    }
    
    private suspend fun startNfqueue(startId: Int) = lifecycleMutex.withLock {
        if (_isRunning.value) {
            Log.w(TAG, "[DEBUG] NFQUEUE already running, skipping")
            return@withLock
        }

        synchronized(stateLock) {
            _lastError.value = null
        }

        // Root NFQUEUE and Android VpnService modes are mutually exclusive.
        // Stop the tun0/VpnService path before installing OUTPUT NFQUEUE rules
        // so TLS ClientHello traffic is not modified by both code paths.
        BypassVpnService.stop(this@NfqueueService)
        delay(500)
        
        Log.i(TAG, "[DEBUG] ========== STARTING NFQUEUE SERVICE ==========")
        Log.i(TAG, "[DEBUG] Step 1: Starting foreground service...")
        
        // Start foreground immediately
        startForeground(NOTIFICATION_ID, createNotification(getString(R.string.root_nfqueue_starting)))
        
        // Load settings
        Log.i(TAG, "[DEBUG] Step 2: Loading settings...")
        loadSettings()
        Log.i(TAG, "[DEBUG] Settings loaded: method=${_settings.desyncMethod}, rootMode=${_settings.useRootMode}")
        
        // Check root
        Log.i(TAG, "[DEBUG] Step 3: Checking root access...")
        val isRooted = RootHelper.isRooted(forceCheck = true)
        Log.i(TAG, "[DEBUG] Root status: $isRooted")
        
        if (!isRooted) {
            Log.e(TAG, "[DEBUG] FAILED: Device is not rooted!")
            val errMsg = getString(R.string.root_no_access)
            synchronized(stateLock) {
                _lastError.value = errMsg
                _isRunning.value = false
            }
            updateNotification(errMsg)
            delay(2000)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return@withLock
        }
        
        // Initialize daemon
        Log.i(TAG, "[DEBUG] Step 4: Initializing daemon...")
        updateNotification(getString(R.string.root_nfqueue_starting))
        
        val initResult = try {
            DaemonController.initialize(this@NfqueueService)
        } catch (e: Exception) {
            Log.e(TAG, "[DEBUG] Daemon init exception: ${e.message}")
            e.printStackTrace()
            false
        }
        Log.i(TAG, "[DEBUG] Daemon initialize result: $initResult")
        
        if (!initResult) {
            Log.e(TAG, "[DEBUG] FAILED: Daemon initialization failed!")
            // Error message based on condition
            val errorMsg = when {
                !RootHelper.isRooted() -> getString(R.string.root_no_access)
                else -> getString(R.string.root_daemon_error)
            }
            synchronized(stateLock) {
                _lastError.value = errorMsg
                _isRunning.value = false
            }
            updateNotification(getString(R.string.root_error_prefix, errorMsg))
            delay(3000)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return@withLock
        }
        
        // Convert settings to daemon format
        Log.i(TAG, "[DEBUG] Step 5: Preparing daemon settings...")
        val daemonSettings = NfqueueSettings(
            method = _settings.desyncMethod.forRootDaemon().name,
            firstPacketSize = _settings.firstPacketSize,
            splitDelay = _settings.splitDelay.toInt(),
            splitCount = _settings.splitCount,
            desyncHttps = _settings.desyncHttps,
            desyncHttp = _settings.desyncHttp,
            mixHostCase = _settings.mixHostCase,
            blockQuic = _settings.blockQuic,
            fakeTtl = _settings.fakeTtl,
            whitelist = _settings.whitelist
        )
        Log.i(TAG, "[DEBUG] Daemon settings: $daemonSettings")
        
        // Start NFQUEUE via daemon
        Log.i(TAG, "[DEBUG] Step 6: Starting NFQUEUE via daemon...")
        updateNotification(getString(R.string.root_nfqueue_starting))
        
        val startResult = DaemonController.startNfqueue(daemonSettings)
        Log.i(TAG, "[DEBUG] NFQUEUE start result: $startResult")
        
        if (!startResult) {
            Log.e(TAG, "[DEBUG] FAILED: NFQUEUE start failed!")
            LogManager.e("NFQUEUE start failed")
            val errMsg = getString(R.string.root_nfqueue_failed)
            synchronized(stateLock) {
                _lastError.value = errMsg
                _isRunning.value = false
            }
            updateNotification(errMsg)
            delay(2000)
            DaemonController.stopDaemon()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return@withLock
        }

        // Automatically configure Private DNS (DoT) if enabled and not already
        // set by the user. Failures surface as a UI warning without blocking NFQUEUE.
        runCatching {
            RootDnsManager.applyIfNeeded(this@NfqueueService, _settings)
        }.onFailure {
            Log.w(TAG, "Root DNS apply error: ${it.message}")
        }
        
        val myGen = synchronized(stateLock) {
            val nextGen = ++sessionGeneration
            _lastError.value = null
            _isRunning.value = true
            _stats.value = RootStats(running = true)
            nextGen
        }
        Log.i(TAG, "[DEBUG] Step 7: SUCCESS! NFQUEUE is now running")
        LogManager.i("NFQUEUE started (daemon mode)")
        updateNotification(getString(R.string.root_bypass_active))
        
        // Start status monitoring
        startStatusMonitoring(myGen)
        
        Log.i(TAG, "[DEBUG] ========== NFQUEUE SERVICE STARTED ==========")
    }
    
    private suspend fun stopNfqueue(stopStartId: Int? = null) = lifecycleMutex.withLock {
        Log.i(TAG, "Stopping NFQUEUE service...")
        
        // Invalidate pending reloads and status updates immediately while keeping
        // _isRunning true until daemon cleanup finishes so Start cannot overlap Stop.
        synchronized(stateLock) {
            sessionGeneration++
            _lastError.value = null
            reloadJob?.cancel()
            reloadJob = null
            statusJob?.cancel()
            statusJob = null
        }
        
        // Stop NFQUEUE via daemon
        DaemonController.stopNfqueue()
        
        // Stop daemon
        DaemonController.stopDaemon()

        // Restore original Private DNS if Netrix was the one that modified it.
        runCatching {
            RootDnsManager.restoreIfManaged(this@NfqueueService, _settings, isServiceRunning = false)
        }.onFailure {
            Log.w(TAG, "Root DNS restore error: ${it.message}")
        }
        
        val targetStopId = synchronized(stateLock) {
            _isRunning.value = false
            _stats.value = RootStats()
            stopStartId ?: lastStartId
        }
        LogManager.i("NFQUEUE stopped")
        
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (targetStopId > 0) stopSelf(targetStopId) else stopSelf()
    }
    
    private fun loadSettings() {
        _settings = SettingsRepository.currentSettings
        Log.i(TAG, "Settings loaded: method=${_settings.desyncMethod}")
    }
    
    private suspend fun reloadSettingsInternal() = lifecycleMutex.withLock {
        val myGen = synchronized(stateLock) {
            if (!_isRunning.value) return@withLock
            sessionGeneration
        }
        loadSettings()
        
        val daemonSettings = NfqueueSettings(
            method = _settings.desyncMethod.forRootDaemon().name,
            firstPacketSize = _settings.firstPacketSize,
            splitDelay = _settings.splitDelay.toInt(),
            splitCount = _settings.splitCount,
            desyncHttps = _settings.desyncHttps,
            desyncHttp = _settings.desyncHttp,
            mixHostCase = _settings.mixHostCase,
            blockQuic = _settings.blockQuic,
            fakeTtl = _settings.fakeTtl,
            whitelist = _settings.whitelist
        )
        
        val outcome = DaemonController.updateSettingsDetailed(daemonSettings)
        val shouldSyncDns = synchronized(stateLock) {
            if (!_isRunning.value || sessionGeneration != myGen) {
                false
            } else {
                when (outcome) {
                    SettingsUpdateOutcome.APPLIED -> {
                        _lastError.value = null
                        Log.i(TAG, "Settings reloaded")
                        LogManager.i("Root settings reloaded")
                        updateNotification(getString(R.string.root_bypass_active))
                    }
                    SettingsUpdateOutcome.REJECTED -> {
                        val errMsg = getString(R.string.root_settings_reload_failed)
                        _lastError.value = errMsg
                        Log.e(TAG, "Daemon rejected settings reload; previous daemon settings remain active")
                        LogManager.e("Root settings reload rejected by daemon")
                        updateNotification(errMsg)
                    }
                    SettingsUpdateOutcome.UNCONFIRMED -> {
                        val errMsg = getString(R.string.root_settings_reload_unconfirmed)
                        _lastError.value = errMsg
                        Log.w(TAG, "Settings reload outcome could not be confirmed due to IPC error")
                        LogManager.w("Root settings reload could not be confirmed")
                        updateNotification(errMsg)
                    }
                }
                true
            }
        }
        if (shouldSyncDns) {
            runCatching {
                if (_settings.useDoh) {
                    RootDnsManager.applyIfNeeded(this@NfqueueService, _settings)
                } else {
                    RootDnsManager.restoreIfManaged(this@NfqueueService, _settings, isServiceRunning = true)
                }
            }.onFailure {
                Log.w(TAG, "Root DNS reload sync error: ${it.message}")
            }
        }
    }
    
    private fun startStatusMonitoring(expectedGen: Long) {
        statusJob = serviceScope.launch {
            while (synchronized(stateLock) { _isRunning.value && sessionGeneration == expectedGen }) {
                try {
                    val status = DaemonController.getStatus()
                    synchronized(stateLock) {
                        if (!_isRunning.value || sessionGeneration != expectedGen) return@launch
                        _stats.value = RootStats(
                            running = status.running,
                            packetsTotal = status.packetsTotal,
                            packetsBypassed = status.packetsBypassed
                        )
                    }
                    if (!status.running) {
                        val shouldStop = synchronized(stateLock) {
                            if (!_isRunning.value || sessionGeneration != expectedGen) {
                                false
                            } else {
                                sessionGeneration++
                                reloadJob?.cancel()
                                reloadJob = null
                                true
                            }
                        }
                        if (shouldStop) {
                            lifecycleMutex.withLock {
                                // Daemon stopped unexpectedly
                                Log.w(TAG, "Daemon stopped unexpectedly")
                                val errMsg = getString(R.string.root_connection_lost)
                                runCatching {
                                    RootDnsManager.restoreIfManaged(this@NfqueueService, _settings, isServiceRunning = false)
                                }.onFailure {
                                    Log.w(TAG, "Root DNS restore error after disconnect: ${it.message}")
                                }
                                synchronized(stateLock) {
                                    _lastError.value = errMsg
                                }
                                updateNotification(errMsg)
                                delay(2000)
                                val targetStopId = synchronized(stateLock) {
                                    _isRunning.value = false
                                    _stats.value = RootStats()
                                    lastStartId
                                }
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                if (targetStopId > 0) stopSelf(targetStopId) else stopSelf()
                            }
                        }
                        break
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Status check error: ${e.message}")
                }
                delay(5000) // Check every 5 seconds
            }
        }
    }
    
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "NFQUEUE Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "DPI bypass running in root mode"
                setShowBadge(false)
            }
            
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }
    
    private fun createNotification(text: String? = null): Notification {
        val notificationText = text ?: getString(R.string.root_bypass_active)
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        
        val stopIntent = Intent(this, NfqueueService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this, 0, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.root_notification_title))
            .setContentText(notificationText)
            .setSmallIcon(R.drawable.ic_netrix)
            .setContentIntent(pendingIntent)
            .addAction(R.drawable.ic_stop, getString(R.string.vpn_notification_stop), stopPendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }
    
    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, createNotification(text))
    }
}

data class RootStats(
    val running: Boolean = false,
    val packetsTotal: Long = 0,
    val packetsBypassed: Long = 0
)
