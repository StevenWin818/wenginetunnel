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
import androidx.core.content.ContextCompat
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.delay
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.clickable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.ui.viewinterop.AndroidView
import android.widget.ImageView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.foundation.layout.size

import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.IconButton
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.autofill.AutofillType
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalAutofill
import androidx.compose.ui.platform.LocalAutofillTree
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme

@Composable
fun WrdPassTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = if (darkTheme) {
        dynamicDarkColorScheme(context)
    } else {
        dynamicLightColorScheme(context)
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}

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
                        errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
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
            WrdPassTheme {
                var currentTab by remember { mutableIntStateOf(0) }
                var config by remember { mutableStateOf(securityManager.getConfig()) }
                var savedAccounts by remember { mutableStateOf(securityManager.getSavedAccounts()) }
                var activeUser by remember { mutableStateOf(securityManager.getUsername() ?: "") }
                var activePass by remember { mutableStateOf(securityManager.getPassword() ?: "") }
                var accountSyncNonce by remember { mutableIntStateOf(0) }
                var loginLockNonce by remember { mutableIntStateOf(0) }
                var showAccountDialog by remember { mutableStateOf(false) }
                var showMfaDialog by remember { mutableStateOf(false) }
                var mfaExecution by remember { mutableStateOf("") }
                var pendingVpnStart by remember { mutableStateOf<Pair<String, String>?>(null) }
                var connectJob by remember { mutableStateOf<Job?>(null) }
                var pendingNotificationConnect by remember { mutableStateOf<Pair<String, String>?>(null) }
                var notificationPermissionRequested by remember { mutableStateOf(false) }

                val refreshAccountsAndLock = {
                    savedAccounts = securityManager.getSavedAccounts()
                    activeUser = securityManager.getUsername() ?: ""
                    activePass = securityManager.getPassword() ?: ""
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

                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            NavigationBarItem(
                                selected = currentTab == 0,
                                onClick = { currentTab = 0 },
                                icon = { Icon(Icons.Default.Home, contentDescription = "连接") },
                                label = { Text("连接") }
                            )
                            NavigationBarItem(
                                selected = currentTab == 1,
                                onClick = { currentTab = 1 },
                                icon = { Icon(Icons.Default.Settings, contentDescription = "配置") },
                                label = { Text("分流") }
                            )
                        }
                    }
                ) { padding ->
                    Box(modifier = Modifier.padding(padding)) {
                        when (currentTab) {
                            0 -> LoginScreen(
                                config = config,
                                initialUser = activeUser,
                                initialPass = activePass,
                                accountSyncNonce = accountSyncNonce,
                                loginLockNonce = loginLockNonce,
                                savedAccounts = savedAccounts,
                                onConfigChange = { config = it; securityManager.saveConfig(it) },
                                onConnect = { user, pass ->
                                    if (VpnStateManager.vpnState.value != VpnStateManager.VpnState.DISCONNECTED ||
                                        pendingNotificationConnect != null
                                    ) {
                                        return@LoginScreen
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
                                        return@LoginScreen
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
                                        return@LoginScreen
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
                                onOpenAccountSwitcher = { showAccountDialog = true },
                                onRequestBiometricUnlock = { onUnlocked ->
                                    authenticateForPasswordReveal(
                                        onSuccess = onUnlocked,
                                        onMessage = { msg ->
                                            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                                        }
                                    )
                                }
                            )
                            1 -> SplitSettingsScreen(
                                config = config,
                                onConfigChange = { config = it; securityManager.saveConfig(it) }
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
                    if (showAccountDialog) {
                        AccountSwitcherDialog(
                            accounts = savedAccounts,
                            currentUsername = activeUser,
                            onDismiss = { showAccountDialog = false },
                            onSelectAccount = { account ->
                                val selected = securityManager.selectAccount(account.username) ?: account
                                savedAccounts = securityManager.getSavedAccounts()
                                activeUser = selected.username
                                activePass = selected.password
                                accountSyncNonce += 1
                                VpnStateManager.clearError()
                                lifecycleScope.launch(Dispatchers.IO) {
                                    runCatching { webvpncore.Webvpncore.resetSession() }
                                }
                                showAccountDialog = false
                                Toast.makeText(this@MainActivity, "已切换账号：${selected.username}", Toast.LENGTH_SHORT).show()
                            },
                            onDeleteAccount = { account ->
                                val remaining = securityManager.removeAccount(config.webvpnBaseUrl, account.username)
                                savedAccounts = remaining
                                if (activeUser == account.username) {
                                    activeUser = securityManager.getUsername() ?: ""
                                    activePass = securityManager.getPassword() ?: ""
                                    accountSyncNonce += 1
                                }
                                VpnStateManager.clearError()
                                lifecycleScope.launch(Dispatchers.IO) {
                                    runCatching { webvpncore.Webvpncore.resetSession() }
                                }
                            },
                            onUseNewAccount = {
                                activeUser = ""
                                activePass = ""
                                accountSyncNonce += 1
                                VpnStateManager.clearError()
                                lifecycleScope.launch(Dispatchers.IO) {
                                    runCatching { webvpncore.Webvpncore.resetSession() }
                                }
                                showAccountDialog = false
                            },
                            onClearAll = {
                                securityManager.clearAllSessions()
                                savedAccounts = emptyList()
                                activeUser = ""
                                activePass = ""
                                accountSyncNonce += 1
                                VpnStateManager.clearError()
                                lifecycleScope.launch(Dispatchers.IO) {
                                    runCatching { webvpncore.Webvpncore.resetSession() }
                                }
                                showAccountDialog = false
                                Toast.makeText(this@MainActivity, "已清除全部本地账号与会话缓存", Toast.LENGTH_SHORT).show()
                            }
                        )
                    }
                }
            }
        }
    }

}

@Composable
fun AccountSwitcherDialog(
    accounts: List<SavedAccount>,
    currentUsername: String,
    onDismiss: () -> Unit,
    onSelectAccount: (SavedAccount) -> Unit,
    onDeleteAccount: (SavedAccount) -> Unit,
    onUseNewAccount: () -> Unit,
    onClearAll: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("账号管理与切换") },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                if (accounts.isEmpty()) {
                    Text(
                        text = "暂无已保存的账号，登录成功后会自动安全保存（按账号隔离会话 Cookie）。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = Color.Gray
                    )
                } else {
                    LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp)) {
                        items(accounts, key = { it.username }) { account ->
                            val isSelected = account.username == currentUsername
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onSelectAccount(account) }
                                    .padding(vertical = 8.dp, horizontal = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (isSelected) Icons.Filled.Check else Icons.Filled.Person,
                                    contentDescription = null,
                                    tint = if (isSelected) MaterialTheme.colorScheme.primary else Color.Gray
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = account.username,
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = if (isSelected) MaterialTheme.colorScheme.primary else Color.Unspecified
                                    )
                                    Text(
                                        text = if (isSelected) "当前选中" else "点击切换",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.Gray
                                    )
                                }
                                IconButton(onClick = { onDeleteAccount(account) }) {
                                    Icon(
                                        imageVector = Icons.Filled.Delete,
                                        contentDescription = "删除账号 ${account.username}",
                                        tint = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    TextButton(onClick = onUseNewAccount) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("使用其他账号")
                    }
                    if (accounts.isNotEmpty()) {
                        TextButton(onClick = onClearAll) {
                            Text("清空全部", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("关闭")
            }
        }
    )
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun LoginScreen(
    config: ProxyConfig,
    initialUser: String,
    initialPass: String,
    accountSyncNonce: Int,
    loginLockNonce: Int,
    savedAccounts: List<SavedAccount>,
    onConfigChange: (ProxyConfig) -> Unit,
    onConnect: (String, String) -> Unit,
    onDisconnect: () -> Unit,
    onOpenAccountSwitcher: () -> Unit,
    onRequestBiometricUnlock: (() -> Unit) -> Unit
) {
    var user by remember { mutableStateOf(initialUser) }
    var pass by remember { mutableStateOf(initialPass) }
    var isStoredPasswordLocked by remember { mutableStateOf(initialPass.isNotEmpty()) }
    var passwordVisible by remember { mutableStateOf(initialPass.isEmpty()) }

    LaunchedEffect(accountSyncNonce) {
        if (accountSyncNonce > 0) {
            user = initialUser
            pass = initialPass
            isStoredPasswordLocked = initialPass.isNotEmpty()
            passwordVisible = initialPass.isEmpty()
        }
    }

    LaunchedEffect(loginLockNonce) {
        if (loginLockNonce > 0 && pass.isNotEmpty()) {
            isStoredPasswordLocked = true
            passwordVisible = false
        }
    }

    // 退出界面/切入后台时自动隐藏并重新锁定已保存密码
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && pass.isNotEmpty()) {
                passwordVisible = false
                if (savedAccounts.any { it.username == user.trim() && it.password == pass }) {
                    isStoredPasswordLocked = true
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    val autofill = LocalAutofill.current
    val autofillTree = LocalAutofillTree.current

    val vpnState by VpnStateManager.vpnState.collectAsState()
    val connectionMsg by VpnStateManager.connectionMsg.collectAsState()
    val lastError by VpnStateManager.lastError.collectAsState()
    val connectedUser by VpnStateManager.connectedUser.collectAsState()
    val traffic by VpnStateManager.trafficStats.collectAsState()
    val isDisconnected = vpnState == VpnStateManager.VpnState.DISCONNECTED

    Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.Center) {
        Text("WRD-Pass", style = MaterialTheme.typography.headlineLarge)
        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text = when (vpnState) {
                VpnStateManager.VpnState.DISCONNECTED -> "当前状态：未连接"
                VpnStateManager.VpnState.CONNECTING -> "当前状态：${connectionMsg.ifEmpty { "连接中..." }}"
                VpnStateManager.VpnState.CONNECTED -> {
                    if (!connectedUser.isNullOrBlank()) {
                        "当前状态：已连接 ($connectedUser) 🟢"
                    } else {
                        "当前状态：已连接 🟢"
                    }
                }
            },
            color = if (vpnState == VpnStateManager.VpnState.CONNECTED) Color(0xFF4CAF50) else Color.Gray,
            style = MaterialTheme.typography.bodyMedium
        )

        if (isDisconnected && !lastError.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = lastError ?: "",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }

        if (vpnState == VpnStateManager.VpnState.CONNECTED) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "↑ ${formatBytes(traffic.txSpeed)}/s   ↓ ${formatBytes(traffic.rxSpeed)}/s",
                style = MaterialTheme.typography.bodySmall,
                color = Color.Gray
            )
        }

        Spacer(modifier = Modifier.height(16.dp))
        
        TextField(
            value = config.webvpnBaseUrl, 
            onValueChange = { onConfigChange(config.copy(webvpnBaseUrl = it)) }, 
            enabled = isDisconnected,
            label = { Text("WebVPN 地址") }, 
            modifier = Modifier.fillMaxWidth()
        )
        
        Spacer(modifier = Modifier.height(8.dp))
        
        // 用户名输入框 (支持 Autofill Username)
        val userAutofillNode = remember {
            AutofillNode(
                autofillTypes = listOf(AutofillType.Username),
                onFill = { user = it }
            )
        }
        autofillTree += userAutofillNode
        
        TextField(
            value = user, 
            onValueChange = { newUser ->
                user = newUser
                val matched = savedAccounts.firstOrNull { it.username == newUser.trim() }
                if (matched != null && matched.password == pass && pass.isNotEmpty()) {
                    // 仅当保持原已保存密码时维持锁定状态
                } else if (isStoredPasswordLocked) {
                    pass = ""
                    isStoredPasswordLocked = false
                    passwordVisible = true
                }
            }, 
            enabled = isDisconnected,
            label = { Text("用户名") }, 
            modifier = Modifier
                .fillMaxWidth()
                .onGloballyPositioned { userAutofillNode.boundingBox = it.localBoundingBoxOf(it) }
                .onFocusChanged { if (it.isFocused) autofill?.requestAutofillForNode(userAutofillNode) else autofill?.cancelAutofillForNode(userAutofillNode) }
        )
        
        Spacer(modifier = Modifier.height(8.dp))
        
        // 密码输入框 (支持 Autofill Password；输入时可见，退出再进入后锁定不可见，需指纹/面部解锁查看)
        val passAutofillNode = remember {
            AutofillNode(
                autofillTypes = listOf(AutofillType.Password),
                onFill = {
                    pass = it
                    isStoredPasswordLocked = false
                    passwordVisible = true
                }
            )
        }
        autofillTree += passAutofillNode

        TextField(
            value = pass, 
            onValueChange = { newVal ->
                if (isStoredPasswordLocked) {
                    val nextInput = if (newVal.startsWith(pass) && newVal.length > pass.length) {
                        newVal.substring(pass.length)
                    } else {
                        ""
                    }
                    pass = nextInput
                    isStoredPasswordLocked = false
                    passwordVisible = true
                } else {
                    pass = newVal
                }
            }, 
            enabled = isDisconnected,
            label = { Text("密码") },
            visualTransformation = if (passwordVisible && !isStoredPasswordLocked) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            trailingIcon = {
                val image = when {
                    isStoredPasswordLocked -> Icons.Filled.Lock
                    passwordVisible -> Icons.Filled.Visibility
                    else -> Icons.Filled.VisibilityOff
                }
                val description = when {
                    isStoredPasswordLocked -> "验证指纹或面部以查看密码"
                    passwordVisible -> "隐藏密码"
                    else -> "显示密码"
                }
                IconButton(onClick = {
                    if (isStoredPasswordLocked) {
                        onRequestBiometricUnlock {
                            isStoredPasswordLocked = false
                            passwordVisible = true
                        }
                    } else {
                        passwordVisible = !passwordVisible
                    }
                }) {
                    Icon(imageVector = image, contentDescription = description)
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .onGloballyPositioned { passAutofillNode.boundingBox = it.localBoundingBoxOf(it) }
                .onFocusChanged { if (it.isFocused) autofill?.requestAutofillForNode(passAutofillNode) else autofill?.cancelAutofillForNode(passAutofillNode) }
        )
        
        Spacer(modifier = Modifier.height(24.dp))
        
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Button(
                onClick = { onConnect(user, pass) },
                enabled = isDisconnected,
                modifier = Modifier.weight(1f)
            ) {
                Text("连接")
            }
            Spacer(modifier = Modifier.width(16.dp))
            Button(
                onClick = { onDisconnect() },
                enabled = !isDisconnected,
                modifier = Modifier.weight(1f)
            ) {
                Text("断开")
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.Center
        ) {
            TextButton(
                onClick = onOpenAccountSwitcher,
                enabled = isDisconnected
            ) {
                Icon(Icons.Filled.Person, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (savedAccounts.isNotEmpty()) "切换 / 管理账号 (${savedAccounts.size})" else "账号管理")
            }
        }
    }
}

@Composable
fun DrawableIcon(drawable: android.graphics.drawable.Drawable, modifier: Modifier = Modifier) {
    AndroidView(
        factory = { context ->
            ImageView(context)
        },
        update = { imageView ->
            imageView.setImageDrawable(drawable)
        },
        modifier = modifier
    )
}

@Composable
fun SplitSettingsScreen(config: ProxyConfig, onConfigChange: (ProxyConfig) -> Unit) {
    val context = LocalContext.current
    var appList by remember { mutableStateOf<List<AppInfo>>(emptyList()) }
    var isLoading by remember { mutableStateOf(false) }
    var showAppList by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        isLoading = true
        withContext(Dispatchers.IO) {
            appList = AppUtils.getInstalledApps(context)
        }
        isLoading = false
    }

    if (showAppList && config.proxyMode == ProxyMode.BY_APP) {
        AppSelectionScreen(
            appList = appList,
            allowedApps = config.allowedApps,
            onUpdateAllowedApps = { newList -> onConfigChange(config.copy(allowedApps = newList)) },
            onBack = { showAppList = false }
        )
    } else {
        Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            Text("分流配置", style = MaterialTheme.typography.titleLarge)
            Spacer(modifier = Modifier.height(16.dp))
            
            Text("代理模式", style = MaterialTheme.typography.titleMedium)
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = config.proxyMode == ProxyMode.ALL, onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.ALL)) })
                Text("全局")
                Spacer(modifier = Modifier.width(8.dp))
                RadioButton(selected = config.proxyMode == ProxyMode.BY_APP, onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.BY_APP)) })
                Text("分应用")
                Spacer(modifier = Modifier.width(8.dp))
                RadioButton(selected = config.proxyMode == ProxyMode.BY_IP, onClick = {}, enabled = false)
                Text("按IP段(暂未支持)", color = Color.Gray)
            }

            Spacer(modifier = Modifier.height(16.dp))

            when (config.proxyMode) {
                ProxyMode.ALL -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "全局代理模式下，系统所有应用程序的流量都将被代理（通过系统 HTTP 代理）。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color.Gray,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
                ProxyMode.BY_APP -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        if (isLoading) {
                            CircularProgressIndicator()
                        } else {
                            Button(onClick = { showAppList = true }) {
                                Text("选择代理应用 (${config.allowedApps.size} 个已选)")
                            }
                        }
                    }
                }
                ProxyMode.BY_IP -> {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "按 IP 段分流模式暂未支持，请先切换为“全局”或“分应用”模式后再连接。",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Text("名单 (CIDR IP段，每行一个)：", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(8.dp))
                        TextField(
                            value = config.allowedIps.joinToString("\n"),
                            onValueChange = { 
                                val list = it.split("\n").filter { s -> s.isNotBlank() }
                                onConfigChange(config.copy(allowedIps = list))
                            },
                            modifier = Modifier.fillMaxWidth().weight(1f)
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun AppSelectionScreen(
    appList: List<AppInfo>,
    allowedApps: List<String>,
    onUpdateAllowedApps: (List<String>) -> Unit,
    onBack: () -> Unit
) {
    // 拦截物理返回键
    BackHandler(onBack = onBack)

    var searchQuery by remember { mutableStateOf("") }
    var showSelectedOnly by remember { mutableStateOf(false) } // 仅看已选

    // 过滤逻辑
    val displayApps = remember(appList, searchQuery, showSelectedOnly, allowedApps) {
        appList.filter { app ->
            val matchSearch = app.name.contains(searchQuery, ignoreCase = true) ||
                              app.packageName.contains(searchQuery, ignoreCase = true)
            val matchSelected = if (showSelectedOnly) allowedApps.contains(app.packageName) else true
            matchSearch && matchSelected
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        // 顶栏和返回按钮
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.Default.ArrowBack, contentDescription = "返回")
            }
            Text("选择代理应用", style = MaterialTheme.typography.titleLarge)
        }
        
        Spacer(modifier = Modifier.height(8.dp))
        
        TextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            label = { Text("搜索应用或包名") },
            modifier = Modifier.fillMaxWidth()
        )
        
        // 操作栏：全选、全不选、反选、仅看已选
        FlowRow(
            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            TextButton(onClick = { onUpdateAllowedApps(appList.map { it.packageName }) }) {
                Text("全选")
            }
            TextButton(onClick = { onUpdateAllowedApps(emptyList()) }) {
                Text("全不选")
            }
            TextButton(onClick = {
                val currentSet = allowedApps.toSet()
                val inverted = appList.map { it.packageName }.filter { it !in currentSet }
                onUpdateAllowedApps(inverted)
            }) {
                Text("反选")
            }
            FilterChip(
                selected = showSelectedOnly,
                onClick = { showSelectedOnly = !showSelectedOnly },
                label = { Text("仅看已选") }
            )
        }

        // 下方原有的 LazyColumn 渲染 displayApps...
        LazyColumn(modifier = Modifier.fillMaxSize()) {
            items(displayApps, key = { it.packageName }) { app -> 
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            val newList = if (allowedApps.contains(app.packageName)) {
                                allowedApps - app.packageName
                            } else {
                                allowedApps + app.packageName
                            }
                            onUpdateAllowedApps(newList)
                        }
                        .padding(vertical = 8.dp, horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    DrawableIcon(
                        drawable = app.icon,
                        modifier = Modifier.size(40.dp)
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = app.name, style = MaterialTheme.typography.bodyLarge)
                        Text(text = app.packageName, style = MaterialTheme.typography.bodySmall, color = Color.Gray)
                    }
                    Checkbox(
                        checked = allowedApps.contains(app.packageName),
                        onCheckedChange = { checked ->
                            val newList = if (checked) {
                                allowedApps + app.packageName
                            } else {
                                allowedApps - app.packageName
                            }
                            onUpdateAllowedApps(newList)
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun MfaDialog(
    onDismiss: () -> Unit,
    onSendSms: suspend () -> Boolean,
    onSubmit: (String, () -> Unit) -> Unit
) {
    var code by remember { mutableStateOf("") }
    var countdown by remember { mutableIntStateOf(0) }
    var isSendingSms by remember { mutableStateOf(false) }
    var isSubmitting by remember { mutableStateOf(false) }
    val coroutineScope = rememberCoroutineScope()

    LaunchedEffect(countdown) {
        if (countdown > 0) {
            delay(1000L)
            countdown -= 1
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isSubmitting) onDismiss() },
        title = { Text("安全验证") },
        text = {
            Column {
                Text("您的账号需要二次验证")
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextField(
                        value = code,
                        onValueChange = { code = it },
                        enabled = !isSubmitting,
                        label = { Text("验证码") },
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            if (isSendingSms) return@Button
                            isSendingSms = true
                            coroutineScope.launch {
                                try {
                                    if (onSendSms()) {
                                        countdown = 120
                                    }
                                } finally {
                                    isSendingSms = false
                                }
                            }
                        },
                        enabled = countdown == 0 && !isSendingSms && !isSubmitting,
                        modifier = Modifier.padding(start = 8.dp)
                    ) {
                        if (countdown > 0) {
                            Text("${countdown}s")
                        } else if (isSendingSms) {
                            Text("发送中")
                        } else {
                            Text("获取")
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (isSubmitting) return@Button
                    isSubmitting = true
                    onSubmit(code) { isSubmitting = false }
                },
                enabled = code.isNotBlank() && !isSubmitting
            ) {
                Text(if (isSubmitting) "验证中..." else "验证")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !isSubmitting
            ) {
                Text("取消")
            }
        }
    )
}
