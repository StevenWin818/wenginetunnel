package io.github.stevenwin818.wenginetunnel

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import io.github.stevenwin818.wenginetunnel.ui.components.AccountSwitcherSheet
import io.github.stevenwin818.wenginetunnel.ui.components.GatewaySettingsSheet
import io.github.stevenwin818.wenginetunnel.ui.components.MfaDialog
import io.github.stevenwin818.wenginetunnel.ui.screens.AppSelectionScreen
import io.github.stevenwin818.wenginetunnel.ui.screens.HomeScreen
import io.github.stevenwin818.wenginetunnel.ui.screens.validateProxyConfigForConnect
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var securityManager: SecurityManager
    private lateinit var loginManager: LoginManager

    private fun authenticateForPasswordReveal(
        onSuccess: () -> Unit,
        onMessage: (String) -> Unit
    ) {
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val biometricManager = getSystemService(BiometricManager::class.java)
        if (biometricManager == null || biometricManager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            onMessage("设备未设置指纹、面部或锁屏密码，无法查看已保存的密码，可直接连接或清空重新输入")
            return
        }

        val prompt = BiometricPrompt.Builder(this)
            .setTitle("验证身份以查看密码")
            .setSubtitle("请使用指纹、面部识别或设备锁屏密码")
            .setAllowedAuthenticators(authenticators)
            .build()

        prompt.authenticate(
            CancellationSignal(),
            mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                    ) {
                        onMessage(errString?.toString() ?: "身份验证失败")
                    }
                }

                override fun onAuthenticationFailed() {
                    onMessage("验证未通过，请重试")
                }
            }
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        securityManager = SecurityManager(this)
        loginManager = LoginManager(securityManager)

        setContent {
            WrdTunTheme {
                val vpnState by VpnStateManager.vpnState.collectAsStateWithLifecycle()
                var config by remember { mutableStateOf(securityManager.getConfig()) }
                var savedAccounts by remember { mutableStateOf(securityManager.getSavedAccounts()) }
                var activeUser by remember { mutableStateOf(securityManager.getUsername() ?: "") }
                var activePass by remember { mutableStateOf(securityManager.getPassword() ?: "") }
                var draftUser by remember { mutableStateOf(activeUser) }
                var draftPass by remember { mutableStateOf(activePass) }
                var accountSyncNonce by remember { mutableIntStateOf(0) }
                var loginLockNonce by remember { mutableIntStateOf(0) }

                var showAppSelection by remember { mutableStateOf(false) }
                var showAccountSheet by remember { mutableStateOf(false) }
                var showGatewaySheet by remember { mutableStateOf(false) }
                var showMfaDialog by remember { mutableStateOf(false) }
                var mfaExecution by remember { mutableStateOf("") }

                var pendingVpnStart by remember { mutableStateOf<Pair<String, String>?>(null) }
                var connectJob by remember { mutableStateOf<Job?>(null) }
                var pendingNotificationConnect by remember { mutableStateOf<Pair<String, String>?>(null) }
                var notificationPermissionRequested by remember { mutableStateOf(false) }

                var appList by remember { mutableStateOf<List<AppInfo>>(emptyList()) }
                var isAppsLoading by remember { mutableStateOf(true) }

                LaunchedEffect(Unit) {
                    isAppsLoading = true
                    try {
                        appList = withContext(Dispatchers.IO) {
                            AppUtils.getInstalledApps(this@MainActivity)
                        }
                    } finally {
                        isAppsLoading = false
                    }
                }

                LaunchedEffect(vpnState) {
                    if (vpnState != VpnStateManager.VpnState.DISCONNECTED) {
                        showAccountSheet = false
                    } else {
                        showMfaDialog = false
                    }
                }

                val resetGoSession = {
                    lifecycleScope.launch(Dispatchers.IO) {
                        runCatching { webvpncore.Webvpncore.resetSession() }
                    }
                    Unit
                }

                val updateConfig: (ProxyConfig) -> Unit = { newConfig ->
                    val previousError = validateProxyConfigForConnect(config, packageName)
                    config = newConfig
                    securityManager.saveConfig(newConfig)
                    if (previousError != null && validateProxyConfigForConnect(newConfig, packageName) == null) {
                        VpnStateManager.clearError()
                    }
                }

                val refreshAccountsAndLock = {
                    savedAccounts = securityManager.getSavedAccounts()
                    activeUser = securityManager.getUsername() ?: ""
                    activePass = securityManager.getPassword() ?: ""
                    draftUser = activeUser
                    draftPass = activePass
                    loginLockNonce += 1
                }

                val startWebVpnService = { cookie: String, username: String ->
                    val serviceIntent = Intent(this@MainActivity, WebVpnService::class.java).apply {
                        putExtra("config", config)
                        putExtra("cookie", cookie)
                        putExtra("username", username)
                    }
                    startForegroundService(serviceIntent)
                }

                val vpnLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.StartActivityForResult()
                ) { result ->
                    val pending = pendingVpnStart
                    pendingVpnStart = null
                    if (result.resultCode == RESULT_OK) {
                        if (pending != null) {
                            startWebVpnService(pending.first, pending.second)
                        } else {
                            VpnStateManager.setDisconnected()
                            Toast.makeText(this@MainActivity, "VPN 权限已获取，请再次点击连接", Toast.LENGTH_SHORT).show()
                        }
                    } else {
                        val msg = "未授予 VPN 权限，连接已取消"
                        VpnStateManager.setDisconnected(msg)
                        Toast.makeText(this@MainActivity, msg, Toast.LENGTH_SHORT).show()
                    }
                }

                val launchVpn = { cookie: String, username: String ->
                    val intent = VpnService.prepare(this@MainActivity)
                    if (intent != null) {
                        pendingVpnStart = cookie to username
                        vpnLauncher.launch(intent)
                    } else {
                        startWebVpnService(cookie, username)
                    }
                }

                val onAuthSuccess: (String, String) -> Unit = { cookie, username ->
                    if (VpnStateManager.vpnState.value == VpnStateManager.VpnState.CONNECTING) {
                        refreshAccountsAndLock()
                        launchVpn(cookie, username)
                    }
                }

                val beginLoginAndConnect: (String, String) -> Unit = { user, pass ->
                    if (VpnStateManager.vpnState.value == VpnStateManager.VpnState.DISCONNECTED) {
                        connectJob?.cancel()
                        VpnStateManager.setConnecting("正在准备登录...")
                        connectJob = lifecycleScope.launch {
                            try {
                                val casUrl = config.casLoginUrl
                                when (val result = loginManager.login(config.webvpnBaseUrl, casUrl, user, pass, config.userAgent)) {
                                    is LoginResult.Success -> {
                                        if (isActive) {
                                            onAuthSuccess(result.cookie, result.username)
                                        }
                                    }
                                    is LoginResult.MfaRequired -> {
                                        if (isActive && VpnStateManager.vpnState.value == VpnStateManager.VpnState.CONNECTING) {
                                            mfaExecution = result.execution
                                            showMfaDialog = true
                                        }
                                    }
                                    is LoginResult.Error -> {
                                        if (isActive) {
                                            Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_LONG).show()
                                        }
                                    }
                                    is LoginResult.Cancelled -> Unit
                                }
                            } finally {
                                if (connectJob === coroutineContext[Job]) {
                                    connectJob = null
                                }
                            }
                        }
                    }
                }

                val notificationPermissionLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.RequestPermission()
                ) { granted ->
                    if (!granted) {
                        Toast.makeText(
                            this@MainActivity,
                            "未授予通知权限，将无法在通知栏显示实时网速与快捷断开按钮",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                    val pending = pendingNotificationConnect
                    pendingNotificationConnect = null
                    if (pending != null) {
                        beginLoginAndConnect(pending.first, pending.second)
                    }
                }

                AnimatedContent(
                    targetState = showAppSelection,
                    transitionSpec = {
                        if (targetState) {
                            (slideInHorizontally { it / 4 } + fadeIn()) togetherWith
                                (slideOutHorizontally { -it / 4 } + fadeOut())
                        } else {
                            (slideInHorizontally { -it / 4 } + fadeIn()) togetherWith
                                (slideOutHorizontally { it / 4 } + fadeOut())
                        }
                    },
                    label = "screenTransition"
                ) { selectingApps ->
                    if (selectingApps) {
                        AppSelectionScreen(
                            appList = appList,
                            isLoading = isAppsLoading,
                            allowedApps = config.allowedApps,
                            selfPackageName = packageName,
                            onUpdateAllowedApps = { newList ->
                                updateConfig(config.copy(allowedApps = newList))
                            },
                            onBack = { showAppSelection = false }
                        )
                    } else {
                        HomeScreen(
                            config = config,
                            initialUser = draftUser,
                            initialPass = draftPass,
                            accountSyncNonce = accountSyncNonce,
                            loginLockNonce = loginLockNonce,
                            savedAccounts = savedAccounts,
                            appList = appList,
                            isAppsLoading = isAppsLoading,
                            selfPackageName = packageName,
                            onConfigChange = updateConfig,
                            onConnect = { user, pass ->
                                if (VpnStateManager.vpnState.value != VpnStateManager.VpnState.DISCONNECTED ||
                                    pendingNotificationConnect != null
                                ) {
                                    return@HomeScreen
                                }
                                val configError = validateProxyConfigForConnect(config, packageName)
                                if (configError != null) {
                                    VpnStateManager.setDisconnected(configError)
                                    Toast.makeText(this@MainActivity, configError, Toast.LENGTH_LONG).show()
                                    return@HomeScreen
                                }
                                val validationError = LoginManager.validateInputs(
                                    config.webvpnBaseUrl,
                                    config.casLoginUrl,
                                    user,
                                    pass
                                )
                                if (validationError != null) {
                                    VpnStateManager.setDisconnected(validationError)
                                    Toast.makeText(this@MainActivity, validationError, Toast.LENGTH_LONG).show()
                                    return@HomeScreen
                                }
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                    !notificationPermissionRequested &&
                                    ContextCompat.checkSelfPermission(
                                        this@MainActivity,
                                        Manifest.permission.POST_NOTIFICATIONS
                                    ) != PackageManager.PERMISSION_GRANTED
                                ) {
                                    notificationPermissionRequested = true
                                    pendingNotificationConnect = user to pass
                                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    return@HomeScreen
                                }
                                beginLoginAndConnect(user, pass)
                            },
                            onDisconnect = {
                                val hadPendingLogin = connectJob != null ||
                                    showMfaDialog ||
                                    pendingVpnStart != null ||
                                    pendingNotificationConnect != null
                                connectJob?.cancel()
                                connectJob = null
                                pendingVpnStart = null
                                pendingNotificationConnect = null
                                showMfaDialog = false
                                if (hadPendingLogin) {
                                    lifecycleScope.launch { loginManager.cancelMfa() }
                                }
                                val serviceIntent = Intent(this@MainActivity, WebVpnService::class.java).apply {
                                    action = "STOP"
                                }
                                startService(serviceIntent)
                            },
                            onOpenAccountSwitcher = { showAccountSheet = true },
                            onOpenGatewaySettings = { showGatewaySheet = true },
                            onOpenAppSelection = { showAppSelection = true },
                            onRequestBiometricUnlock = { onUnlocked ->
                                authenticateForPasswordReveal(
                                    onSuccess = onUnlocked,
                                    onMessage = { msg ->
                                        Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                                    }
                                )
                            },
                            onDraftCredentialsChange = { u, p ->
                                draftUser = u
                                draftPass = p
                            }
                        )
                    }
                }

                if (showMfaDialog) {
                    MfaDialog(
                        onDismiss = {
                            showMfaDialog = false
                            lifecycleScope.launch { loginManager.cancelMfa() }
                        },
                        onSendSms = {
                            val res = loginManager.sendSms()
                            if (res.isSuccess) {
                                Toast.makeText(this@MainActivity, "验证码已发送", Toast.LENGTH_SHORT).show()
                                true
                            } else {
                                val err = res.exceptionOrNull()?.message ?: "发送验证码失败"
                                Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                                false
                            }
                        },
                        onSubmit = { code, onDone ->
                            lifecycleScope.launch {
                                when (val result = loginManager.submitMfa(mfaExecution, code)) {
                                    is LoginResult.Success -> {
                                        onDone()
                                        showMfaDialog = false
                                        onAuthSuccess(result.cookie, result.username)
                                    }
                                    is LoginResult.Error -> {
                                        onDone()
                                        Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_LONG).show()
                                    }
                                    else -> onDone()
                                }
                            }
                        }
                    )
                }

                if (showAccountSheet) {
                    AccountSwitcherSheet(
                        accounts = savedAccounts,
                        currentUsername = if (draftUser.trim() == activeUser.trim()) activeUser else "",
                        onDismiss = { showAccountSheet = false },
                        onSelectAccount = { account ->
                            val selected = securityManager.selectAccount(account.username) ?: account
                            savedAccounts = securityManager.getSavedAccounts()
                            activeUser = selected.username
                            activePass = selected.password
                            draftUser = selected.username
                            draftPass = selected.password
                            accountSyncNonce += 1
                            VpnStateManager.clearError()
                            resetGoSession()
                            showAccountSheet = false
                            Toast.makeText(this@MainActivity, "已切换账号：${selected.username}", Toast.LENGTH_SHORT).show()
                        },
                        onDeleteAccount = { account ->
                            val remaining = securityManager.removeAccount(config.webvpnBaseUrl, account.username)
                            savedAccounts = remaining
                            if (activeUser == account.username) {
                                activeUser = securityManager.getUsername() ?: ""
                                activePass = securityManager.getPassword() ?: ""
                                if (draftUser.trim() == account.username || draftUser.isBlank()) {
                                    draftUser = activeUser
                                    draftPass = activePass
                                    accountSyncNonce += 1
                                }
                            }
                            VpnStateManager.clearError()
                            resetGoSession()
                        },
                        onUseNewAccount = {
                            activeUser = ""
                            activePass = ""
                            draftUser = ""
                            draftPass = ""
                            accountSyncNonce += 1
                            VpnStateManager.clearError()
                            resetGoSession()
                            showAccountSheet = false
                        },
                        onClearAll = {
                            securityManager.clearAllSessions()
                            savedAccounts = emptyList()
                            activeUser = ""
                            activePass = ""
                            draftUser = ""
                            draftPass = ""
                            accountSyncNonce += 1
                            VpnStateManager.clearError()
                            resetGoSession()
                            showAccountSheet = false
                            Toast.makeText(this@MainActivity, "已清除全部本地账号与会话缓存", Toast.LENGTH_SHORT).show()
                        }
                    )
                }

                if (showGatewaySheet) {
                    GatewaySettingsSheet(
                        currentUrl = config.webvpnBaseUrl,
                        isEditable = vpnState == VpnStateManager.VpnState.DISCONNECTED,
                        onDismiss = { showGatewaySheet = false },
                        onSave = { newUrl ->
                            val changed = config.webvpnBaseUrl != newUrl
                            config = config.copy(webvpnBaseUrl = newUrl)
                            securityManager.saveConfig(config)
                            VpnStateManager.clearError()
                            if (changed) {
                                resetGoSession()
                            }
                            showGatewaySheet = false
                            Toast.makeText(this@MainActivity, "网关地址已保存", Toast.LENGTH_SHORT).show()
                        }
                    )
                }
            }
        }
    }
}
