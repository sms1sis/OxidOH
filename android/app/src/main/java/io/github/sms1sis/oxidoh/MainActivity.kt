package io.github.sms1sis.oxidoh

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ListAlt
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import io.github.sms1sis.oxidoh.ui.components.AboutDialog
import io.github.sms1sis.oxidoh.ui.components.DrawerContent
import io.github.sms1sis.oxidoh.ui.screens.DashboardScreen
import io.github.sms1sis.oxidoh.ui.screens.ODoHEndpoint
import io.github.sms1sis.oxidoh.ui.screens.LogScreen
import io.github.sms1sis.oxidoh.ui.screens.StatsScreen
import io.github.sms1sis.oxidoh.ui.screens.AppSelectionScreen
import io.github.sms1sis.oxidoh.ui.theme.OxidOHTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val context = LocalContext.current
            val prefs = remember { context.getSharedPreferences("settings", MODE_PRIVATE) }
            var themeMode by remember { mutableStateOf(prefs.getString("theme", "System") ?: "System") }
            var notchMode by remember { mutableStateOf(prefs.getBoolean("notch_mode", true)) }
            
            val darkTheme = when (themeMode) {
                "Light" -> false
                "Dark" -> true
                "AMOLED" -> true
                else -> isSystemInDarkTheme()
            }
            
            val amoled = themeMode == "AMOLED"

            LaunchedEffect(notchMode) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val window = (context as android.app.Activity).window
                    val params = window.attributes
                    params.layoutInDisplayCutoutMode = if (notchMode) {
                        WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
                    } else {
                        WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_DEFAULT
                    }
                    window.attributes = params
                }
            }

            DisposableEffect(darkTheme) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(
                        android.graphics.Color.TRANSPARENT,
                        android.graphics.Color.TRANSPARENT,
                    ) { darkTheme },
                    navigationBarStyle = SystemBarStyle.auto(
                        android.graphics.Color.TRANSPARENT,
                        android.graphics.Color.TRANSPARENT,
                    ) { darkTheme }
                )
                onDispose {}
            }

            OxidOHTheme(darkTheme = darkTheme, amoled = amoled, dynamicColor = false) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    ProxyScreen(
                        themeMode = themeMode,
                        onThemeChange = { 
                            themeMode = it
                            prefs.edit().putString("theme", it).apply()
                        },
                        notchMode = notchMode,
                        onNotchModeChange = {
                            notchMode = it
                            prefs.edit().putBoolean("notch_mode", it).apply()
                        }
                    )
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    fun ProxyScreen(themeMode: String, onThemeChange: (String) -> Unit, notchMode: Boolean, onNotchModeChange: (Boolean) -> Unit) {
        val context = LocalContext.current
        val prefs = remember { context.getSharedPreferences("settings", MODE_PRIVATE) }
        
        var isRunning by remember { mutableStateOf(ProxyService.isProxyRunning) }
        var currentTab by remember { mutableStateOf(0) }
        var latency by remember { mutableStateOf(0) }
        var logs by remember { mutableStateOf(emptyArray<String>()) }
        var stats by remember { mutableStateOf(intArrayOf(0, 0, 0)) }
        var logEnabled by remember { mutableStateOf(prefs.getBoolean("log_enabled", true)) }
        var telemetryEnabled by remember { mutableStateOf(prefs.getBoolean("telemetry_enabled", true)) }
        // Push the saved choice to the native side (also persists on every change).
        LaunchedEffect(logEnabled) {
            ProxyService.setLogEnabled(logEnabled)
            prefs.edit().putBoolean("log_enabled", logEnabled).apply()
        }
        LaunchedEffect(telemetryEnabled) {
            ProxyService.setTelemetryEnabled(telemetryEnabled)
            prefs.edit().putBoolean("telemetry_enabled", telemetryEnabled).apply()
        }
        var showAppSelection by remember { mutableStateOf(false) }
        var excludedApps by remember { mutableStateOf(prefs.getStringSet("excluded_apps", emptySet()) ?: emptySet()) }
        
        var autoStart by remember { mutableStateOf(prefs.getBoolean("auto_start", false)) }
        var allowIpv6 by remember { mutableStateOf(prefs.getBoolean("allow_ipv6", false)) }
        var cacheTtl by remember { mutableStateOf(prefs.getString("cache_ttl", "300") ?: "300") }
        var tcpLimit by remember { mutableStateOf(prefs.getString("tcp_limit", "20") ?: "20") }
        var pollInterval by remember { mutableStateOf(prefs.getString("poll_interval", "120") ?: "120") }
        var useHttp3 by remember { mutableStateOf(prefs.getBoolean("use_http3", false)) }
        var heartbeatEnabled by remember { mutableStateOf(prefs.getBoolean("heartbeat_enabled", true)) }
        var heartbeatDomain by remember { mutableStateOf(prefs.getString("heartbeat_domain", "google.com") ?: "google.com") }
        var heartbeatInterval by remember { mutableStateOf(prefs.getString("heartbeat_interval", "10") ?: "10") }

        // Debounced heartbeat settings
        var pendingHeartbeatDomain by remember { mutableStateOf(heartbeatDomain) }
        var pendingHeartbeatInterval by remember { mutableStateOf(heartbeatInterval) }
        var pendingCacheTtl by remember { mutableStateOf(cacheTtl) }
        var pendingTcpLimit by remember { mutableStateOf(tcpLimit) }
        var pendingPollInterval by remember { mutableStateOf(pollInterval) }

                val defaultBootstrap = "1.1.1.1,8.8.8.8"
                val targets = listOf(
                    ODoHEndpoint("Cloudflare", "https://odoh.cloudflare-dns.com/dns-query"),
                    ODoHEndpoint("Crypto.sx", "https://odoh.crypto.sx/dns-query"),
                    ODoHEndpoint("Tiarap.org", "https://doh.tiarap.org/odoh"),
                    ODoHEndpoint("Tiarap JP", "https://doh.tiar.app/odoh"),
                    ODoHEndpoint("dnscry.pt Dhaka", "https://dac01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Mumbai", "https://bom02.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Singapore", "https://sin03.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Hong Kong", "https://hkg01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Frankfurt", "https://fra01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Amsterdam", "https://ams01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt London", "https://lon01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt Zurich", "https://zrh01.dnscry.pt/dns-query"),
                    ODoHEndpoint("dnscry.pt New York", "https://nyc01.dnscry.pt/dns-query"),
                    ODoHEndpoint("Custom Target", "")
                )
                val relays = listOf(
                    ODoHEndpoint("None (Direct)", ""),
                    ODoHEndpoint("Fastly (edgecompute.app)", "https://odoh-relay.edgecompute.app/proxy"),
                    ODoHEndpoint("Numa (numa.rs)", "https://odoh-relay.numa.rs/relay"),
                    ODoHEndpoint("sh2o (sh2o.link)", "https://odoh-relay.sh2o.link/proxy"),
                    ODoHEndpoint("Custom Relay", "")
                )

                fun composeEndpoint(targetUrl: String, relayUrl: String): String =
                    if (relayUrl.isBlank()) targetUrl.trim() else "${targetUrl.trim()} ${relayUrl.trim()}"

                var selectedTargetIndex by remember { mutableStateOf(prefs.getInt("selected_target", 0).coerceIn(0, targets.lastIndex)) }
                var selectedRelayIndex by remember { mutableStateOf(prefs.getInt("selected_relay", 1).coerceIn(0, relays.lastIndex)) }
                val defaultUrl = composeEndpoint(targets[selectedTargetIndex].url, relays[selectedRelayIndex].url)
                    .ifBlank { composeEndpoint(targets[0].url, relays[1].url) }
                // Active settings (Source of truth for Service/Prefs)
        var resolverUrl by remember { mutableStateOf(prefs.getString("resolver_url", defaultUrl) ?: defaultUrl) }
        var bootstrapDns by remember { mutableStateOf(prefs.getString("bootstrap_dns", defaultBootstrap) ?: defaultBootstrap) }
        var listenPort by remember { mutableStateOf(prefs.getString("listen_port", "5053") ?: "5053") }

        // UI State (Pending user input)
        var pendingResolverUrl by remember { mutableStateOf(resolverUrl) }
        var pendingBootstrapDns by remember { mutableStateOf(bootstrapDns) }
        var pendingListenPort by remember { mutableStateOf(listenPort) }
        
        val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
        val scope = rememberCoroutineScope()
        var showAboutDialog by remember { mutableStateOf(false) }
        val uriHandler = LocalUriHandler.current

        // Something (newer Compose / Android) moves focus "into" the drawer when it opens. In touch
        // mode clickable items aren't focusable but text fields always are, so focus lands on the
        // first text field (CACHE_TTL_SEC) and pops the keyboard. Keep the drawer's text fields
        // unfocusable until the drawer is fully open and settled; drop any focus/keyboard otherwise.
        val focusManager = LocalFocusManager.current
        val keyboardController = LocalSoftwareKeyboardController.current
        var drawerInputReady by remember { mutableStateOf(false) }
        LaunchedEffect(drawerState.currentValue, drawerState.targetValue) {
            val settledOpen = drawerState.currentValue == DrawerValue.Open &&
                drawerState.targetValue == DrawerValue.Open
            if (settledOpen) {
                delay(300)
                drawerInputReady = true
            } else {
                drawerInputReady = false
                focusManager.clearFocus(force = true)
                keyboardController?.hide()
            }
        }

        val powerManager = remember { context.getSystemService(Context.POWER_SERVICE) as PowerManager }
        var isIgnoringBatteryOptimizations by remember {
            mutableStateOf(
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    powerManager.isIgnoringBatteryOptimizations(context.packageName)
                } else true
            )
        }

        val batteryOptimizationLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) {
            isIgnoringBatteryOptimizations = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                powerManager.isIgnoringBatteryOptimizations(context.packageName)
            } else true
        }

        fun requestBatteryOptimization() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                try {
                    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                        data = android.net.Uri.parse("package:${context.packageName}")
                    }
                    batteryOptimizationLauncher.launch(intent)
                } catch (e: Exception) {
                    // Fallback to settings page if direct request fails
                    val intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    batteryOptimizationLauncher.launch(intent)
                }
            }
        }

        val permissionLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { isGranted ->
            if (!isGranted) {
                Log.w("OxidOH", "Notification permission denied")
            }
        }

        LaunchedEffect(Unit) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }

            // Inform the user about battery optimization via Toast on first run
            if (!isIgnoringBatteryOptimizations) {
                val hasPrompted = prefs.getBoolean("battery_prompted", false)
                if (!hasPrompted) {
                    val msg = context.getString(R.string.battery_prompt)
                    android.widget.Toast.makeText(context, msg, android.widget.Toast.LENGTH_LONG).show()
                    prefs.edit().putBoolean("battery_prompted", true).apply()
                }
            }
            
            while (true) {
                isRunning = ProxyService.isProxyRunning
                if (isRunning) {
                    val newLat = ProxyService.getLatency()
                    if (newLat > 0 && newLat != latency) {
                        if (BuildConfig.DEBUG) Log.d("OxidOH", "UI Latency update: $newLat ms")
                        latency = newLat
                    }
                    if (telemetryEnabled) stats = ProxyService.getStats()
                }
                // Fetch logs always — not just when running — so the viewer
                // stays populated after the proxy stops and shows final entries.
                logs = ProxyService.getLogs()
                delay(1000)
            }
        }

        // Debounce effect for text-input settings
        LaunchedEffect(pendingHeartbeatDomain, pendingHeartbeatInterval, pendingResolverUrl, pendingBootstrapDns, pendingListenPort, pendingCacheTtl, pendingTcpLimit, pendingPollInterval) {
            delay(1500) // Wait for 1.5s after user stops typing
            
            var changed = false
            if (heartbeatDomain != pendingHeartbeatDomain) { heartbeatDomain = pendingHeartbeatDomain; changed = true }
            if (heartbeatInterval != pendingHeartbeatInterval) { heartbeatInterval = pendingHeartbeatInterval; changed = true }
            if (resolverUrl != pendingResolverUrl) { resolverUrl = pendingResolverUrl; changed = true }
            if (bootstrapDns != pendingBootstrapDns) { bootstrapDns = pendingBootstrapDns; changed = true }
            if (listenPort != pendingListenPort) { listenPort = pendingListenPort; changed = true }
            if (cacheTtl != pendingCacheTtl) { cacheTtl = pendingCacheTtl; changed = true }
            if (tcpLimit != pendingTcpLimit) { tcpLimit = pendingTcpLimit; changed = true }
            if (pollInterval != pendingPollInterval) { pollInterval = pendingPollInterval; changed = true }

            if (changed) {
                val finalResolverUrl = pendingResolverUrl
                val finalBootstrapDns = pendingBootstrapDns
                val finalListenPort = pendingListenPort
                val finalCacheTtl = pendingCacheTtl
                val finalTcpLimit = pendingTcpLimit
                val finalPollInterval = pendingPollInterval

                prefs.edit()
                    .putString("heartbeat_domain", heartbeatDomain)
                    .putString("heartbeat_interval", heartbeatInterval)
                    .putString("resolver_url", finalResolverUrl)
                    .putString("bootstrap_dns", finalBootstrapDns)
                    .putString("listen_port", finalListenPort)
                    .putBoolean("allow_ipv6", allowIpv6)
                    .putString("cache_ttl", finalCacheTtl)
                    .putString("tcp_limit", finalTcpLimit)
                    .putString("poll_interval", finalPollInterval)
                    .putBoolean("use_http3", useHttp3)
                    .putInt("selected_target", selectedTargetIndex)
                    .putInt("selected_relay", selectedRelayIndex)
                    .apply()
                
                if (isRunning) {
                    startProxyService(finalResolverUrl, finalListenPort, finalBootstrapDns, allowIpv6, finalCacheTtl, finalTcpLimit, finalPollInterval, useHttp3, heartbeatEnabled, heartbeatDomain, heartbeatInterval)
                }
            }
        }

        val vpnPermissionLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == RESULT_OK) {
                startProxyService(resolverUrl, listenPort, bootstrapDns, allowIpv6, cacheTtl, tcpLimit, pollInterval, useHttp3, heartbeatEnabled, heartbeatDomain, heartbeatInterval)
                isRunning = true
            }
        }

        if (showAboutDialog) {
            AboutDialog(onDismiss = { showAboutDialog = false }, uriHandler = uriHandler)
        }

        if (showAppSelection) {
            AppSelectionScreen(
                excludedApps = excludedApps,
                onBack = { showAppSelection = false },
                onToggleApp = { pkg ->
                    val newSet = excludedApps.toMutableSet()
                    if (newSet.contains(pkg)) newSet.remove(pkg) else newSet.add(pkg)
                    excludedApps = newSet
                    prefs.edit().putStringSet("excluded_apps", newSet).apply()
                }
            )
            return
        }

        val onToggle: () -> Unit = {
            if (isRunning) {
                val stopIntent = Intent(context, ProxyService::class.java).apply { action = "STOP" }
                context.startService(stopIntent)
                isRunning = false
            } else {
                val vpnIntent = VpnService.prepare(context)
                if (vpnIntent != null) vpnPermissionLauncher.launch(vpnIntent)
                else {
                    try {
                        startProxyService(resolverUrl, listenPort, bootstrapDns, allowIpv6, cacheTtl, tcpLimit, pollInterval, useHttp3, heartbeatEnabled, heartbeatDomain, heartbeatInterval)
                        isRunning = true
                    } catch (e: Exception) {
                        android.util.Log.e("OxidOH", "Failed to start proxy service", e)
                    }
                }
            }
        }

        ModalNavigationDrawer(
            drawerState = drawerState,
            drawerContent = {
                ModalDrawerSheet(
                    drawerContainerColor = MaterialTheme.colorScheme.surface
                ) {
                    DrawerContent(
                        themeMode = themeMode,
                        autoStart = autoStart,
                        allowIpv6 = allowIpv6,
                        cacheTtl = pendingCacheTtl,
                        tcpLimit = pendingTcpLimit,
                        pollInterval = pendingPollInterval,
                        useHttp3 = useHttp3,
                        heartbeatEnabled = heartbeatEnabled,
                        heartbeatDomain = pendingHeartbeatDomain,
                        heartbeatInterval = pendingHeartbeatInterval,
                        onThemeChange = onThemeChange,
                        notchMode = notchMode,
                        onNotchModeChange = onNotchModeChange,
                        onAutoStartChange = { 
                            autoStart = it
                            prefs.edit().putBoolean("auto_start", it).apply()
                        },
                        onAllowIpv6Change = { enabled ->
                            allowIpv6 = enabled
                            prefs.edit().putBoolean("allow_ipv6", enabled).apply()
                            if (isRunning) {
                                startProxyService(resolverUrl, listenPort, bootstrapDns, enabled, cacheTtl, tcpLimit, pollInterval, useHttp3, heartbeatEnabled, heartbeatDomain, heartbeatInterval)
                            }
                        },
                        onCacheTtlChange = { pendingCacheTtl = it },
                        onTcpLimitChange = { pendingTcpLimit = it },
                        onPollIntervalChange = { pendingPollInterval = it },
                        onHttp3Change = { enabled ->
                            useHttp3 = enabled
                            prefs.edit().putBoolean("use_http3", enabled).apply()
                            if (isRunning) {
                                startProxyService(resolverUrl, listenPort, bootstrapDns, allowIpv6, cacheTtl, tcpLimit, pollInterval, enabled, heartbeatEnabled, heartbeatDomain, heartbeatInterval)
                            }
                        },
                        onHeartbeatChange = { enabled ->
                            heartbeatEnabled = enabled
                            prefs.edit().putBoolean("heartbeat_enabled", enabled).apply()
                            if (isRunning) {
                                startProxyService(resolverUrl, listenPort, bootstrapDns, allowIpv6, cacheTtl, tcpLimit, pollInterval, useHttp3, enabled, heartbeatDomain, heartbeatInterval)
                            }
                        },
                        onHeartbeatDomainChange = { pendingHeartbeatDomain = it },
                        onHeartbeatIntervalChange = { pendingHeartbeatInterval = it },
                        isIgnoringBatteryOptimizations = isIgnoringBatteryOptimizations,
                        onRequestBatteryOptimization = { requestBatteryOptimization() },
                        onAppExclusionClick = { showAppSelection = true },
                        onAboutClick = { showAboutDialog = true },
                        onClose = { scope.launch { drawerState.close() } },
                        textInputEnabled = drawerInputReady
                    )
                }
            }
        ) {
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                topBar = {
                    CenterAlignedTopAppBar(
                        title = {
                            Row(verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Default.Shield, null, modifier = Modifier.size(20.dp),
                                    tint = MaterialTheme.colorScheme.primary)
                                Text("OXIDOH", fontWeight = FontWeight.Black, letterSpacing = 4.sp,
                                    color = MaterialTheme.colorScheme.primary)
                            }
                        },
                        navigationIcon = {
                            Surface(
                                onClick = { scope.launch { drawerState.open() } },
                                shape = RoundedCornerShape(2.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.padding(start = 12.dp).size(38.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.Filled.Menu, "Menu", modifier = Modifier.size(20.dp),
                                        tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        },
                        actions = {
                            if (isRunning && latency > 0) {
                                val latColor = when {
                                    latency < 150 -> io.github.sms1sis.oxidoh.ui.theme.NeonGreen
                                    latency < 400 -> io.github.sms1sis.oxidoh.ui.theme.AmberAlert
                                    else -> io.github.sms1sis.oxidoh.ui.theme.CrimsonThreat
                                }
                                Surface(
                                    color = latColor.copy(alpha = 0.08f),
                                    shape = RoundedCornerShape(2.dp),
                                    modifier = Modifier.padding(end = 12.dp).height(38.dp),
                                    border = BorderStroke(1.dp, latColor.copy(alpha = 0.4f))
                                ) {
                                    Row(modifier = Modifier.padding(horizontal = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Box(Modifier.size(5.dp).background(latColor, CircleShape))
                                        Text("${latency}ms", style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.Bold, color = latColor, letterSpacing = 1.sp)
                                    }
                                }
                            } else {
                                Spacer(Modifier.width(50.dp))
                            }
                        },
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.surface)
                    )
                },
                bottomBar = {
                    Box(modifier = Modifier.fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surface)
                    ) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, thickness = 0.5.dp)
                        Row(
                            modifier = Modifier
                                .windowInsetsPadding(WindowInsets.navigationBars)
                                .height(60.dp)
                                .fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            listOf(
                                Icons.Filled.Dashboard to "RADAR",
                                Icons.AutoMirrored.Filled.ListAlt to "COMMS",
                                Icons.Filled.BarChart to "TELEM"
                            ).forEachIndexed { index, pair ->
                                val selected = currentTab == index
                                val color = if (selected) MaterialTheme.colorScheme.primary
                                            else MaterialTheme.colorScheme.onSurfaceVariant
                                Column(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(2.dp))
                                        .clickable { currentTab = index }
                                        .background(if (selected) MaterialTheme.colorScheme.primary.copy(0.08f) else Color.Transparent)
                                        .padding(horizontal = 20.dp, vertical = 8.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(3.dp)
                                ) {
                                    Icon(pair.first, null, tint = color, modifier = Modifier.size(20.dp))
                                    Text(pair.second, style = MaterialTheme.typography.labelSmall,
                                        color = color, letterSpacing = 1.5.sp, fontSize = 8.sp)
                                }
                            }
                        }
                    }
                }
            ) { contentPadding ->

                Box(modifier = Modifier
                    .padding(contentPadding)
                    .consumeWindowInsets(contentPadding)
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                    .fillMaxSize()) {

                    when (currentTab) {
                        0 -> DashboardScreen(
                            isRunning = isRunning,
                            latency = latency,
                            resolverUrl = pendingResolverUrl,
                            bootstrapDns = pendingBootstrapDns,
                            listenPort = pendingListenPort,
                            targets = targets,
                            selectedTargetIndex = selectedTargetIndex,
                            onTargetSelect = { index ->
                                selectedTargetIndex = index
                                prefs.edit().putInt("selected_target", index).apply()
                                if (index < targets.lastIndex && selectedRelayIndex < relays.lastIndex) {
                                    pendingResolverUrl = composeEndpoint(targets[index].url, relays[selectedRelayIndex].url)
                                    pendingBootstrapDns = defaultBootstrap
                                }
                            },
                            relays = relays,
                            selectedRelayIndex = selectedRelayIndex,
                            onRelaySelect = { index ->
                                selectedRelayIndex = index
                                prefs.edit().putInt("selected_relay", index).apply()
                                if (selectedTargetIndex < targets.lastIndex && index < relays.lastIndex) {
                                    pendingResolverUrl = composeEndpoint(targets[selectedTargetIndex].url, relays[index].url)
                                    pendingBootstrapDns = defaultBootstrap
                                }
                            },
                            onUrlChange = { pendingResolverUrl = it },
                            onBootstrapChange = { pendingBootstrapDns = it },
                            onPortChange = { pendingListenPort = it },
                            onToggle = onToggle
                        )
                        1 -> LogScreen(logs, logEnabled) {
                            logEnabled = !logEnabled
                            android.widget.Toast.makeText(context,
                                context.getString(if (logEnabled) R.string.log_capture_on else R.string.log_capture_off),
                                android.widget.Toast.LENGTH_SHORT).show()
                        }
                        2 -> StatsScreen(stats, telemetryEnabled) {
                            telemetryEnabled = !telemetryEnabled
                            android.widget.Toast.makeText(context,
                                context.getString(if (telemetryEnabled) R.string.telemetry_on else R.string.telemetry_off),
                                android.widget.Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }
        }
    }

    private fun startProxyService(resolverUrl: String, listenPort: String, bootstrapDns: String, allowIpv6: Boolean, cacheTtl: String, tcpLimit: String, pollInterval: String, useHttp3: Boolean, heartbeatEnabled: Boolean, heartbeatDomain: String, heartbeatInterval: String) {
        val intent = Intent(this, ProxyService::class.java).apply {
            putExtra("resolverUrl", resolverUrl)
            putExtra("listenPort", listenPort.toIntOrNull() ?: 5053)
            putExtra("bootstrapDns", bootstrapDns)
            putExtra("allowIpv6", allowIpv6)
            putExtra("cacheTtl", cacheTtl.toLongOrNull() ?: 300L)
            putExtra("tcpLimit", tcpLimit.toIntOrNull() ?: 20)
            putExtra("pollInterval", pollInterval.toLongOrNull() ?: 120L)
            putExtra("useHttp3", useHttp3)
            putExtra("heartbeatEnabled", heartbeatEnabled)
            putExtra("heartbeatDomain", heartbeatDomain)
            putExtra("heartbeatInterval", heartbeatInterval.toLongOrNull() ?: 10L)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent)
        else startService(intent)
    }
}
