package com.enki.netrix.ui.screens

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.filled.Article
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.enki.netrix.R
import com.enki.netrix.data.DpiSettings
import com.enki.netrix.data.SettingsRepository
import com.enki.netrix.data.VpnState
import com.enki.netrix.native.NfqueueService
import com.enki.netrix.native.RootDnsManager
import com.enki.netrix.native.RootDnsStatus
import com.enki.netrix.ui.components.ConnectionStatusCard
import com.enki.netrix.ui.components.VpnConnectionButton
import com.enki.netrix.vpn.BypassVpnService
import com.enki.netrix.vpn.LogManager
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onNavigateToSettings: () -> Unit,
    onNavigateToLogs: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current
    
    // Settings
    val settings by SettingsRepository.settings.collectAsState(initial = DpiSettings())
    val useRootMode = settings.useRootMode
    
    // Track VPN/NFQUEUE status in real-time
    val isVpnRunning by BypassVpnService.isRunning.collectAsState()
    val isNfqueueRunning by NfqueueService.isRunning.collectAsState()
    val rootLastError by NfqueueService.lastError.collectAsState()
    val rootDnsStatus by RootDnsManager.status.collectAsState()
    
    // Aktif servis durumu
    val isServiceRunning = if (useRootMode) isNfqueueRunning else isVpnRunning
    var isConnecting by remember { mutableStateOf(false) }
    
    // Calculate actual state
    val vpnState = when {
        isConnecting && !isServiceRunning -> VpnState.CONNECTING
        isServiceRunning -> VpnState.CONNECTED
        useRootMode && rootLastError != null -> VpnState.ERROR
        else -> VpnState.DISCONNECTED
    }

    LaunchedEffect(useRootMode, settings.useDoh, settings.customDnsEnabled, settings.customDns, isNfqueueRunning) {
        if (useRootMode) {
            RootDnsManager.refreshStatus(context, settings, isNfqueueRunning)
        }
    }

    DisposableEffect(lifecycleOwner, useRootMode, settings, isNfqueueRunning) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && useRootMode) {
                RootDnsManager.refreshStatus(context, settings, isNfqueueRunning)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(rootLastError, useRootMode) {
        if (useRootMode && rootLastError != null) {
            isConnecting = false
        }
    }
    
    // Clear connecting flag when service connects or when startup fails to report
    // running. Without this, root-mode failures (for example denied Magisk
    // permission) leave the button stuck on "Connecting…" forever.
    LaunchedEffect(isConnecting, isServiceRunning, useRootMode) {
        if (isServiceRunning) {
            isConnecting = false
        } else if (isConnecting) {
            kotlinx.coroutines.delay(if (useRootMode) 10000L else 8000L)
            if (!isServiceRunning) {
                isConnecting = false
            }
        }
    }
    
    val vpnStats by BypassVpnService.stats.collectAsState()
    val rootStats by NfqueueService.stats.collectAsState()
    val uiStats = selectConnectionStats(useRootMode, vpnStats, rootStats)
    val packetsProcessed = uiStats.packetsProcessed
    val bytesIn = uiStats.bytesIn
    val bytesOut = uiStats.bytesOut
    
    val vpnLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            isConnecting = true
            startVpnService(context)
        }
    }
    
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            painter = painterResource(id = R.drawable.ic_netrix),
                            contentDescription = null,
                            modifier = Modifier.size(32.dp),
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(stringResource(R.string.app_name), fontWeight = FontWeight.Bold)
                    }
                },
                actions = {
                    if (LogManager.enabled) {
                        IconButton(onClick = onNavigateToLogs) {
                            Icon(Icons.AutoMirrored.Filled.Article, stringResource(R.string.nav_logs))
                        }
                    }
                    IconButton(onClick = onNavigateToSettings) {
                        Icon(Icons.Default.Settings, stringResource(R.string.nav_settings))
                    }
                }
            )
        }
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(paddingValues)
                .background(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            MaterialTheme.colorScheme.surface,
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.3f)
                        )
                    )
                )
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Spacer(modifier = Modifier.height(40.dp))
            
            VpnConnectionButton(
                vpnState = vpnState,
                onClick = {
                    when (vpnState) {
                        VpnState.DISCONNECTED, VpnState.ERROR -> {
                            if (useRootMode) {
                                // Root mode: NFQUEUE kullan. Root permission is requested
                                // asynchronously inside NfqueueService to avoid blocking UI.
                                NfqueueService.clearLastError()
                                isConnecting = true
                                NfqueueService.start(context)
                            } else {
                                // Normal mode: VpnService kullan
                                val intent = VpnService.prepare(context)
                                if (intent != null) {
                                    vpnLauncher.launch(intent)
                                } else {
                                    isConnecting = true
                                    startVpnService(context)
                                }
                            }
                        }
                        VpnState.CONNECTED, VpnState.CONNECTING -> {
                            isConnecting = false
                            if (useRootMode) {
                                NfqueueService.stop(context)
                            } else {
                                stopVpnService(context)
                            }
                        }
                    }
                }
            )
            
            Spacer(modifier = Modifier.height(32.dp))
            
            AnimatedContent(
                targetState = vpnState,
                transitionSpec = {
                    fadeIn() + slideInVertically() togetherWith fadeOut() + slideOutVertically()
                },
                label = "statusText"
            ) { state ->
                Text(
                    text = when (state) {
                        VpnState.CONNECTED -> stringResource(R.string.vpn_connected)
                        VpnState.CONNECTING -> stringResource(R.string.vpn_connecting)
                        VpnState.DISCONNECTED -> stringResource(R.string.vpn_disconnected)
                        VpnState.ERROR -> stringResource(R.string.vpn_error)
                    },
                    style = MaterialTheme.typography.titleLarge,
                    textAlign = TextAlign.Center,
                    fontWeight = FontWeight.Medium
                )
            }
            
            Spacer(modifier = Modifier.height(8.dp))
            
            Text(
                text = when (vpnState) {
                    VpnState.CONNECTED -> if (useRootMode) stringResource(R.string.vpn_connected_root_subtitle) else stringResource(R.string.vpn_connected_subtitle)
                    VpnState.CONNECTING -> stringResource(R.string.vpn_connecting_subtitle)
                    VpnState.DISCONNECTED -> stringResource(R.string.vpn_disconnected_subtitle)
                    VpnState.ERROR -> if (useRootMode && rootLastError != null) rootLastError!! else stringResource(R.string.vpn_error_subtitle)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = if (vpnState == VpnState.ERROR && useRootMode && rootLastError != null) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                textAlign = TextAlign.Center
            )
            
            Spacer(modifier = Modifier.height(48.dp))
            
            ConnectionStatusCard(
                vpnState = vpnState,
                packetsProcessed = packetsProcessed,
                bytesIn = bytesIn,
                bytesOut = bytesOut,
                rootMode = useRootMode
            )

            if (useRootMode) {
                Spacer(modifier = Modifier.height(16.dp))
                RootDnsStatusCard(
                    status = rootDnsStatus,
                    isServiceRunning = isNfqueueRunning,
                    onEnableAutoDns = {
                        val updated = settings.copy(useDoh = true)
                        scope.launch {
                            SettingsRepository.updateSettings(updated)
                            if (isNfqueueRunning) {
                                NfqueueService.reloadSettings(context)
                            } else {
                                RootDnsManager.refreshStatus(context, updated, isServiceRunning = false)
                            }
                        }
                    },
                    onRetryApply = {
                        if (isNfqueueRunning) {
                            NfqueueService.reloadSettings(context)
                        } else {
                            scope.launch {
                                RootDnsManager.applyIfNeeded(context, settings)
                            }
                        }
                    },
                    onRestoreBackup = {
                        scope.launch {
                            RootDnsManager.restoreIfManaged(context, settings, isServiceRunning = false)
                        }
                    },
                    onOpenSystemSettings = {
                        RootDnsManager.openSystemDnsSettings(context)
                    }
                )
            }
            
            Spacer(modifier = Modifier.height(24.dp))
            
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.3f)
                )
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = stringResource(R.string.info_how_it_works),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.info_description),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            
            Spacer(modifier = Modifier.height(24.dp))
        }
    }
}

@Composable
private fun RootDnsStatusCard(
    status: RootDnsStatus,
    isServiceRunning: Boolean,
    onEnableAutoDns: () -> Unit,
    onRetryApply: () -> Unit,
    onRestoreBackup: () -> Unit,
    onOpenSystemSettings: () -> Unit
) {
    val isWarning = status is RootDnsStatus.WarningNotProtected ||
        status is RootDnsStatus.ApplyFailed ||
        status is RootDnsStatus.UnsupportedAndroidVersion

    val containerColor = when {
        isWarning -> MaterialTheme.colorScheme.errorContainer
        status is RootDnsStatus.AutoManaged -> MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.6f)
        status is RootDnsStatus.UserConfigured -> MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f)
        else -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)
    }

    val contentColor = if (isWarning) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        MaterialTheme.colorScheme.onSurface
    }

    val icon = when (status) {
        is RootDnsStatus.WarningNotProtected,
        is RootDnsStatus.ApplyFailed,
        is RootDnsStatus.UnsupportedAndroidVersion -> Icons.Default.Warning
        is RootDnsStatus.AutoManaged -> Icons.Default.Lock
        is RootDnsStatus.UserConfigured -> Icons.Default.VerifiedUser
        is RootDnsStatus.ReadyAutoOnConnect -> Icons.Default.Dns
    }

    val iconTint = if (isWarning) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        MaterialTheme.colorScheme.primary
    }

    val title = when (status) {
        is RootDnsStatus.WarningNotProtected -> stringResource(R.string.root_dns_warning_title)
        is RootDnsStatus.ApplyFailed -> stringResource(R.string.root_dns_failed_title)
        is RootDnsStatus.UnsupportedAndroidVersion -> stringResource(R.string.root_dns_unsupported_title)
        is RootDnsStatus.AutoManaged,
        is RootDnsStatus.UserConfigured -> stringResource(R.string.root_dns_active_title)
        is RootDnsStatus.ReadyAutoOnConnect -> stringResource(R.string.root_dns_ready_title)
    }

    val description = when (status) {
        is RootDnsStatus.WarningNotProtected -> stringResource(R.string.root_dns_warning_desc)
        is RootDnsStatus.ApplyFailed -> stringResource(R.string.root_dns_failed_desc, status.targetHostname, status.reason)
        is RootDnsStatus.UnsupportedAndroidVersion -> stringResource(R.string.root_dns_unsupported_desc)
        is RootDnsStatus.AutoManaged -> stringResource(R.string.root_dns_active_auto_desc, status.hostname)
        is RootDnsStatus.UserConfigured -> stringResource(R.string.root_dns_active_user_desc, status.hostname)
        is RootDnsStatus.ReadyAutoOnConnect -> stringResource(R.string.root_dns_ready_desc, status.targetHostname)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = iconTint
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = contentColor
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isWarning) contentColor else MaterialTheme.colorScheme.onSurfaceVariant
                )

                when (status) {
                    is RootDnsStatus.WarningNotProtected -> {
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(onClick = onEnableAutoDns) {
                                Text(stringResource(R.string.root_dns_action_enable_auto))
                            }
                            OutlinedButton(onClick = onOpenSystemSettings) {
                                Text(stringResource(R.string.root_dns_action_open_settings))
                            }
                        }
                    }
                    is RootDnsStatus.ApplyFailed -> {
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(onClick = onRetryApply) {
                                Text(stringResource(R.string.root_dns_action_retry))
                            }
                            OutlinedButton(onClick = onOpenSystemSettings) {
                                Text(stringResource(R.string.root_dns_action_open_settings))
                            }
                        }
                    }
                    is RootDnsStatus.AutoManaged -> {
                        if (!isServiceRunning) {
                            Spacer(modifier = Modifier.height(8.dp))
                            TextButton(onClick = onRestoreBackup) {
                                Text(stringResource(R.string.root_dns_action_restore))
                            }
                        }
                    }
                    is RootDnsStatus.ReadyAutoOnConnect -> {
                        Spacer(modifier = Modifier.height(4.dp))
                        TextButton(
                            onClick = onOpenSystemSettings,
                            contentPadding = PaddingValues(0.dp)
                        ) {
                            Text(stringResource(R.string.root_dns_action_open_settings))
                        }
                    }
                    is RootDnsStatus.UserConfigured,
                    is RootDnsStatus.UnsupportedAndroidVersion -> Unit
                }
            }
        }
    }
}

private fun startVpnService(context: android.content.Context) {
    val intent = Intent(context, BypassVpnService::class.java)
    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
        context.startForegroundService(intent)
    } else {
        context.startService(intent)
    }
}

private fun stopVpnService(context: android.content.Context) {
    val intent = Intent(context, BypassVpnService::class.java).apply { 
        action = BypassVpnService.ACTION_STOP 
    }
    context.startService(intent)
}
