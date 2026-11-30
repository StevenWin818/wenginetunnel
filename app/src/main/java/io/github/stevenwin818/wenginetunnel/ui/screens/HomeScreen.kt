package io.github.stevenwin818.wenginetunnel.ui.screens

import android.content.res.Configuration
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.movableContentOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalAutofillManager
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentType
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.stevenwin818.wenginetunnel.AppInfo
import io.github.stevenwin818.wenginetunnel.ProxyConfig
import io.github.stevenwin818.wenginetunnel.ProxyMode
import io.github.stevenwin818.wenginetunnel.R
import io.github.stevenwin818.wenginetunnel.SavedAccount
import io.github.stevenwin818.wenginetunnel.TrafficStats
import io.github.stevenwin818.wenginetunnel.VpnStateManager
import io.github.stevenwin818.wenginetunnel.formatBytes
import io.github.stevenwin818.wenginetunnel.ui.components.AppIconImage
import io.github.stevenwin818.wenginetunnel.ui.components.WrdTunEmblem
import io.github.stevenwin818.wenginetunnel.ui.theme.TabularDigitsStyle
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme

fun extractGatewayHost(url: String): String {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return ""
    val withoutScheme = trimmed.replaceFirst(Regex("^https?://", RegexOption.IGNORE_CASE), "")
    val authority = withoutScheme
        .substringBefore('/')
        .substringBefore('?')
        .substringBefore('#')
        .substringAfterLast('@')
        .trim()
    if (authority.isEmpty() || authority.startsWith(":")) return ""
    return authority
}

fun effectiveSelectedAppCount(allowedApps: List<String>, selfPackageName: String? = null): Int =
    allowedApps.asSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && it != selfPackageName }
        .distinct()
        .count()

fun validateProxyConfigForConnect(config: ProxyConfig, selfPackageName: String? = null): String? {
    return when (config.proxyMode) {
        ProxyMode.BY_IP -> "检测到旧版按 IP 分流配置（暂未支持），请先切换为「分应用」或「全局」模式"
        ProxyMode.BY_APP -> {
            if (effectiveSelectedAppCount(config.allowedApps, selfPackageName) == 0) {
                "分应用模式下请至少选择一个需要代理的应用"
            } else {
                null
            }
        }
        ProxyMode.ALL -> null
    }
}

internal fun shouldUseTwoPaneLayout(widthDp: Float, heightDp: Float): Boolean =
    widthDp >= 600f || (widthDp >= 520f && widthDp > heightDp)

/**
 * Resolves the resulting password text when editing a locked stored password:
 * typing at the end starts fresh with the newly typed suffix, full-field autofill
 * adopts the filled value, and any other edit wipes the stored secret safely.
 */
internal fun resolveLockedPasswordEdit(
    oldValue: String,
    newValue: String,
    isFullReplacement: Boolean
): String = when {
    newValue.startsWith(oldValue) && newValue.length > oldValue.length ->
        newValue.substring(oldValue.length)
    isFullReplacement -> newValue
    else -> ""
}

internal fun homeStatusSubtitle(
    vpnState: VpnStateManager.VpnState,
    connectionMsg: String,
    connectedUser: String?,
    user: String,
    pass: String,
    proxyMode: ProxyMode,
    selectedAppCount: Int
): String {
    return when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> {
            val trimmedUser = user.trim()
            when {
                trimmedUser.isEmpty() -> "请填写校园网账号以连接"
                pass.isEmpty() -> "请输入密码以连接 · $trimmedUser"
                proxyMode == ProxyMode.BY_IP -> "请先切换分流模式"
                proxyMode == ProxyMode.BY_APP && selectedAppCount == 0 -> "请先选择至少 1 个代理应用"
                else -> "准备就绪 · $trimmedUser"
            }
        }
        VpnStateManager.VpnState.CONNECTING -> connectionMsg.ifBlank { "正在建立加密隧道..." }
        VpnStateManager.VpnState.CONNECTED -> {
            val active = connectedUser?.takeIf { it.isNotBlank() }
            if (active != null) "隧道运行中 · $active" else "隧道运行中"
        }
    }
}

internal fun accountCardSubtitle(
    isDisconnected: Boolean,
    user: String,
    pass: String
): String {
    return when {
        !isDisconnected -> "已锁定"
        user.isBlank() || pass.isBlank() -> "填写账号密码"
        else -> ""
    }
}

@Composable
fun HomeScreen(
    config: ProxyConfig,
    initialUser: String,
    initialPass: String,
    accountSyncNonce: Int,
    loginLockNonce: Int,
    savedAccounts: List<SavedAccount>,
    appList: List<AppInfo>,
    isAppsLoading: Boolean,
    selfPackageName: String? = null,
    onConfigChange: (ProxyConfig) -> Unit,
    onConnect: (String, String) -> Unit,
    onDisconnect: () -> Unit,
    onOpenAccountSwitcher: () -> Unit,
    onOpenGatewaySettings: () -> Unit,
    onOpenAppSelection: () -> Unit,
    onRequestBiometricUnlock: (() -> Unit) -> Unit,
    onDraftCredentialsChange: (String, String) -> Unit = { _, _ -> }
) {
    val vpnState by VpnStateManager.vpnState.collectAsStateWithLifecycle()
    val connectionMsg by VpnStateManager.connectionMsg.collectAsStateWithLifecycle()
    val lastError by VpnStateManager.lastError.collectAsStateWithLifecycle()
    val connectedUser by VpnStateManager.connectedUser.collectAsStateWithLifecycle()
    val traffic by VpnStateManager.trafficStats.collectAsStateWithLifecycle()

    HomeScreenContent(
        vpnState = vpnState,
        connectionMsg = connectionMsg,
        lastError = lastError,
        connectedUser = connectedUser,
        traffic = traffic,
        config = config,
        initialUser = initialUser,
        initialPass = initialPass,
        accountSyncNonce = accountSyncNonce,
        loginLockNonce = loginLockNonce,
        savedAccounts = savedAccounts,
        appList = appList,
        isAppsLoading = isAppsLoading,
        selfPackageName = selfPackageName,
        onClearError = { VpnStateManager.clearError() },
        onConfigChange = onConfigChange,
        onConnect = onConnect,
        onDisconnect = onDisconnect,
        onOpenAccountSwitcher = onOpenAccountSwitcher,
        onOpenGatewaySettings = onOpenGatewaySettings,
        onOpenAppSelection = onOpenAppSelection,
        onRequestBiometricUnlock = onRequestBiometricUnlock,
        onDraftCredentialsChange = onDraftCredentialsChange
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreenContent(
    vpnState: VpnStateManager.VpnState,
    connectionMsg: String,
    lastError: String?,
    connectedUser: String?,
    traffic: TrafficStats,
    config: ProxyConfig,
    initialUser: String,
    initialPass: String,
    accountSyncNonce: Int,
    loginLockNonce: Int,
    savedAccounts: List<SavedAccount>,
    appList: List<AppInfo>,
    isAppsLoading: Boolean,
    selfPackageName: String? = null,
    onClearError: () -> Unit,
    onConfigChange: (ProxyConfig) -> Unit,
    onConnect: (String, String) -> Unit,
    onDisconnect: () -> Unit,
    onOpenAccountSwitcher: () -> Unit,
    onOpenGatewaySettings: () -> Unit,
    onOpenAppSelection: () -> Unit,
    onRequestBiometricUnlock: (() -> Unit) -> Unit,
    onDraftCredentialsChange: (String, String) -> Unit = { _, _ -> }
) {
    val latestSavedAccounts by rememberUpdatedState(savedAccounts)
    val latestOnDraftCredentialsChange by rememberUpdatedState(onDraftCredentialsChange)
    val latestConfig by rememberUpdatedState(config)
    val latestAppList by rememberUpdatedState(appList)
    val latestIsAppsLoading by rememberUpdatedState(isAppsLoading)
    val latestOnConfigChange by rememberUpdatedState(onConfigChange)
    val latestOnConnect by rememberUpdatedState(onConnect)
    val latestOnOpenAccountSwitcher by rememberUpdatedState(onOpenAccountSwitcher)
    val latestOnOpenAppSelection by rememberUpdatedState(onOpenAppSelection)
    val latestOnRequestBiometricUnlock by rememberUpdatedState(onRequestBiometricUnlock)

    val userState = rememberTextFieldState(initialUser)
    val passState = rememberTextFieldState(initialPass)
    val user = userState.text.toString()
    val pass = passState.text.toString()

    val initialHasSavedMatch = initialPass.isNotEmpty() &&
        savedAccounts.any { it.username == initialUser.trim() && it.password == initialPass }
    var isStoredPasswordLocked by remember { mutableStateOf(initialHasSavedMatch) }
    var passwordVisible by remember { mutableStateOf(false) }
    var isAccountExpanded by remember {
        mutableStateOf(initialUser.isBlank() || initialPass.isBlank() || !initialHasSavedMatch)
    }

    val autofillManager = LocalAutofillManager.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    LaunchedEffect(user, pass) {
        latestOnDraftCredentialsChange(user, pass)
    }

    LaunchedEffect(accountSyncNonce) {
        if (accountSyncNonce > 0) {
            userState.setTextAndPlaceCursorAtEnd(initialUser)
            passState.setTextAndPlaceCursorAtEnd(initialPass)
            val isSaved = initialPass.isNotEmpty() &&
                latestSavedAccounts.any { it.username == initialUser.trim() && it.password == initialPass }
            isStoredPasswordLocked = isSaved
            passwordVisible = false
            isAccountExpanded = initialUser.isBlank() || initialPass.isBlank() || !isSaved
        }
    }

    LaunchedEffect(loginLockNonce) {
        if (loginLockNonce > 0 && pass.isNotEmpty() &&
            latestSavedAccounts.any { it.username == user.trim() && it.password == pass }
        ) {
            if (initialUser.isNotBlank() && user != initialUser) {
                userState.setTextAndPlaceCursorAtEnd(initialUser)
            }
            isStoredPasswordLocked = true
            passwordVisible = false
            isAccountExpanded = false
            autofillManager?.commit()
        }
    }

    // 退出界面/切入后台时自动隐藏并重新锁定已保存密码
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && passState.text.isNotEmpty()) {
                passwordVisible = false
                val currentUser = userState.text.toString().trim()
                val currentPass = passState.text.toString()
                if (latestSavedAccounts.any { it.username == currentUser && it.password == currentPass }) {
                    isStoredPasswordLocked = true
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    val isDisconnected = vpnState == VpnStateManager.VpnState.DISCONNECTED
    val latestIsDisconnected by rememberUpdatedState(isDisconnected)
    val gatewayHost = remember(config.webvpnBaseUrl) { extractGatewayHost(config.webvpnBaseUrl) }

    val selectedAppCount = remember(config.allowedApps, selfPackageName) {
        effectiveSelectedAppCount(config.allowedApps, selfPackageName)
    }
    val latestSelectedAppCount by rememberUpdatedState(selectedAppCount)

    val selectedPreviewApps = remember(config.allowedApps, appList, selfPackageName) {
        if (appList.isEmpty() || config.allowedApps.isEmpty()) {
            emptyList()
        } else {
            val map = appList.associateBy { it.packageName }
            config.allowedApps
                .asSequence()
                .filter { it.isNotBlank() && it != selfPackageName }
                .distinct()
                .mapNotNull { map[it] }
                .take(4)
                .toList()
        }
    }
    val latestSelectedPreviewApps by rememberUpdatedState(selectedPreviewApps)

    val statusSubtitle = homeStatusSubtitle(
        vpnState = vpnState,
        connectionMsg = connectionMsg,
        connectedUser = connectedUser,
        user = user,
        pass = pass,
        proxyMode = config.proxyMode,
        selectedAppCount = selectedAppCount
    )

    val handleConnectClick = {
        val currentUser = userState.text.toString()
        val currentPass = passState.text.toString()
        if (currentUser.isBlank() || currentPass.isBlank()) {
            isAccountExpanded = true
        } else {
            focusManager.clearFocus()
            keyboardController?.hide()
        }
        latestOnConnect(currentUser, currentPass)
    }

    val settingsCardsContent = remember(userState, passState) {
        movableContentOf {
            AccountCardSection(
                isDisconnected = latestIsDisconnected,
                userState = userState,
                passState = passState,
                isStoredPasswordLocked = isStoredPasswordLocked,
                passwordVisible = passwordVisible,
                isAccountExpanded = isAccountExpanded,
                savedAccounts = latestSavedAccounts,
                onToggleExpand = { isAccountExpanded = !isAccountExpanded },
                onOpenAccountSwitcher = { latestOnOpenAccountSwitcher() },
                onClearLockedPassword = {
                    passState.clearText()
                    isStoredPasswordLocked = false
                    passwordVisible = false
                },
                onUnlockPasswordEdit = {
                    isStoredPasswordLocked = false
                    passwordVisible = false
                },
                onDoneConnect = {
                    if (latestIsDisconnected) {
                        focusManager.clearFocus()
                        keyboardController?.hide()
                        latestOnConnect(userState.text.toString(), passState.text.toString())
                    }
                },
                onTogglePasswordIcon = {
                    if (isStoredPasswordLocked) {
                        latestOnRequestBiometricUnlock {
                            isStoredPasswordLocked = false
                            passwordVisible = true
                        }
                    } else {
                        passwordVisible = !passwordVisible
                    }
                }
            )

            SplitTunnelingCardSection(
                config = latestConfig,
                isDisconnected = latestIsDisconnected,
                selectedAppCount = latestSelectedAppCount,
                appList = latestAppList,
                isAppsLoading = latestIsAppsLoading,
                selectedPreviewApps = latestSelectedPreviewApps,
                onConfigChange = { latestOnConfigChange(it) },
                onOpenAppSelection = { latestOnOpenAppSelection() }
            )
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets.systemBars.union(WindowInsets.displayCutout),
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.titleLarge
                        )
                        if (gatewayHost.isNotEmpty()) {
                            Text(
                                text = gatewayHost,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.clickable(onClick = onOpenGatewaySettings)
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onOpenGatewaySettings) {
                        Icon(
                            painter = painterResource(R.drawable.ic_ui_settings),
                            contentDescription = "网关设置"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.surface
    ) { innerPadding ->
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
        ) {
            val useTwoPane = shouldUseTwoPaneLayout(maxWidth.value, maxHeight.value)
            val compactLandscapeHero = useTwoPane && maxHeight < 440.dp

            if (useTwoPane) {
                Row(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .widthIn(max = 960.dp)
                        .fillMaxSize()
                        .padding(horizontal = 20.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(20.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier
                            .weight(0.88f)
                            .fillMaxHeight()
                            .verticalScroll(rememberScrollState())
                            .padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        HomeHeroSection(
                            vpnState = vpnState,
                            statusSubtitle = statusSubtitle,
                            traffic = traffic,
                            lastError = lastError,
                            emblemSize = if (compactLandscapeHero) 84.dp else 104.dp,
                            compactSpacing = compactLandscapeHero,
                            onClearError = onClearError,
                            onConnectClick = handleConnectClick,
                            onDisconnectClick = onDisconnect
                        )
                    }

                    Column(
                        modifier = Modifier
                            .weight(1.12f)
                            .fillMaxHeight()
                            .verticalScroll(rememberScrollState())
                            .padding(vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        settingsCardsContent()
                    }
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp)
                        .padding(top = 8.dp, bottom = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Spacer(modifier = Modifier.height(8.dp))
                    HomeHeroSection(
                        vpnState = vpnState,
                        statusSubtitle = statusSubtitle,
                        traffic = traffic,
                        lastError = lastError,
                        emblemSize = 104.dp,
                        compactSpacing = false,
                        onClearError = onClearError,
                        onConnectClick = handleConnectClick,
                        onDisconnectClick = onDisconnect
                    )

                    Spacer(modifier = Modifier.height(18.dp))

                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        settingsCardsContent()
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeHeroSection(
    vpnState: VpnStateManager.VpnState,
    statusSubtitle: String,
    traffic: TrafficStats,
    lastError: String?,
    emblemSize: Dp,
    compactSpacing: Boolean,
    onClearError: () -> Unit,
    onConnectClick: () -> Unit,
    onDisconnectClick: () -> Unit
) {
    val isDisconnected = vpnState == VpnStateManager.VpnState.DISCONNECTED

    WrdTunEmblem(
        vpnState = vpnState,
        modifier = Modifier.size(emblemSize)
    )
    Spacer(modifier = Modifier.height(if (compactSpacing) 10.dp else 14.dp))

    Text(
        text = when (vpnState) {
            VpnStateManager.VpnState.DISCONNECTED -> "未连接"
            VpnStateManager.VpnState.CONNECTING -> "正在连接"
            VpnStateManager.VpnState.CONNECTED -> "已连接"
        },
        style = MaterialTheme.typography.headlineMedium,
        color = when (vpnState) {
            VpnStateManager.VpnState.CONNECTED -> MaterialTheme.colorScheme.primary
            VpnStateManager.VpnState.CONNECTING -> MaterialTheme.colorScheme.tertiary
            VpnStateManager.VpnState.DISCONNECTED -> MaterialTheme.colorScheme.onSurface
        }
    )

    Spacer(modifier = Modifier.height(4.dp))

    Text(
        text = statusSubtitle,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis
    )

    AnimatedVisibility(
        visible = vpnState == VpnStateManager.VpnState.CONNECTED,
        enter = fadeIn() + expandVertically(),
        exit = fadeOut() + shrinkVertically()
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.secondaryContainer,
            modifier = Modifier.padding(top = if (compactSpacing) 8.dp else 12.dp)
        ) {
            Text(
                text = "↑ ${formatBytes(traffic.txSpeed)}/s   ↓ ${formatBytes(traffic.rxSpeed)}/s",
                style = MaterialTheme.typography.labelLarge.merge(TabularDigitsStyle),
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
            )
        }
    }

    AnimatedVisibility(
        visible = isDisconnected && !lastError.isNullOrBlank(),
        enter = fadeIn() + expandVertically(),
        exit = fadeOut() + shrinkVertically()
    ) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.errorContainer,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = if (compactSpacing) 10.dp else 14.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 14.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_error),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = lastError.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = onClearError,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_close),
                        contentDescription = "关闭错误提示",
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
    }

    Spacer(modifier = Modifier.height(if (compactSpacing) 14.dp else 20.dp))

    when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> {
            Button(
                onClick = onConnectClick,
                shape = CircleShape,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(56.dp)
            ) {
                Text(
                    text = "连接",
                    style = MaterialTheme.typography.titleMedium
                )
            }
        }
        VpnStateManager.VpnState.CONNECTING -> {
            FilledTonalButton(
                onClick = onDisconnectClick,
                shape = CircleShape,
                colors = ButtonDefaults.filledTonalButtonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(56.dp)
            ) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "取消连接",
                    style = MaterialTheme.typography.titleMedium
                )
            }
        }
        VpnStateManager.VpnState.CONNECTED -> {
            FilledTonalButton(
                onClick = onDisconnectClick,
                shape = CircleShape,
                colors = ButtonDefaults.filledTonalButtonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(56.dp)
            ) {
                Text(
                    text = "断开连接",
                    style = MaterialTheme.typography.titleMedium
                )
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun AccountCardSection(
    isDisconnected: Boolean,
    userState: TextFieldState,
    passState: TextFieldState,
    isStoredPasswordLocked: Boolean,
    passwordVisible: Boolean,
    isAccountExpanded: Boolean,
    savedAccounts: List<SavedAccount>,
    onToggleExpand: () -> Unit,
    onOpenAccountSwitcher: () -> Unit,
    onClearLockedPassword: () -> Unit,
    onUnlockPasswordEdit: () -> Unit,
    onDoneConnect: () -> Unit,
    onTogglePasswordIcon: () -> Unit
) {
    val user = userState.text.toString()
    val pass = passState.text.toString()
    val accountSubtitle = accountCardSubtitle(
        isDisconnected = isDisconnected,
        user = user,
        pass = pass
    )

    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        ),
        border = BorderStroke(
            1.dp,
            MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = isDisconnected) { onToggleExpand() }
                    .padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.size(40.dp)
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_person),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.padding(8.dp)
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = user.trim().ifEmpty { "登录账号" },
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (accountSubtitle.isNotEmpty()) {
                        Text(
                            text = accountSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                TextButton(
                    onClick = onOpenAccountSwitcher,
                    enabled = isDisconnected,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_swap_horiz),
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (savedAccounts.isNotEmpty()) "切换 (${savedAccounts.size})" else "账号",
                        style = MaterialTheme.typography.labelLarge.merge(TabularDigitsStyle)
                    )
                }

                if (isDisconnected) {
                    IconButton(onClick = onToggleExpand) {
                        Icon(
                            painter = painterResource(
                                if (isAccountExpanded) R.drawable.ic_ui_expand_less else R.drawable.ic_ui_expand_more
                            ),
                            contentDescription = if (isAccountExpanded) "收起账号输入框" else "展开账号输入框"
                        )
                    }
                }
            }

            AnimatedVisibility(
                visible = isAccountExpanded && isDisconnected,
                enter = fadeIn() + expandVertically(),
                exit = fadeOut() + shrinkVertically()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp)
                ) {
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                        modifier = Modifier.padding(bottom = 14.dp)
                    )

                    OutlinedTextField(
                        state = userState,
                        enabled = isDisconnected,
                        label = { Text("用户名") },
                        lineLimits = TextFieldLineLimits.SingleLine,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        inputTransformation = InputTransformation {
                            if (isStoredPasswordLocked) {
                                val editedUser = asCharSequence().toString().trim()
                                val currentPass = passState.text.toString()
                                val matched = savedAccounts.firstOrNull { it.username == editedUser }
                                if (matched == null || matched.password != currentPass || currentPass.isEmpty()) {
                                    onClearLockedPassword()
                                }
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .semantics { contentType = ContentType.Username }
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    OutlinedSecureTextField(
                        state = passState,
                        enabled = isDisconnected,
                        label = { Text("密码") },
                        textObfuscationMode = when {
                            passwordVisible && !isStoredPasswordLocked -> TextObfuscationMode.Visible
                            isStoredPasswordLocked -> TextObfuscationMode.Hidden
                            else -> TextObfuscationMode.System
                        },
                        inputTransformation = InputTransformation {
                            if (isStoredPasswordLocked) {
                                val isFullReplacement = changes.changeCount == 1 &&
                                    changes.getOriginalRange(0).let {
                                        it.start == 0 && it.end == originalText.length
                                    }
                                val next = resolveLockedPasswordEdit(
                                    oldValue = originalText.toString(),
                                    newValue = asCharSequence().toString(),
                                    isFullReplacement = isFullReplacement
                                )
                                replace(0, length, next)
                                onUnlockPasswordEdit()
                            }
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            imeAction = ImeAction.Done
                        ),
                        onKeyboardAction = { onDoneConnect() },
                        trailingIcon = {
                            val iconRes = when {
                                isStoredPasswordLocked -> R.drawable.ic_ui_lock
                                passwordVisible -> R.drawable.ic_ui_visibility
                                else -> R.drawable.ic_ui_visibility_off
                            }
                            val description = when {
                                isStoredPasswordLocked -> "验证指纹或面部以查看密码"
                                passwordVisible -> "隐藏密码"
                                else -> "显示密码"
                            }
                            IconButton(onClick = onTogglePasswordIcon) {
                                Icon(
                                    painter = painterResource(iconRes),
                                    contentDescription = description
                                )
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .semantics { contentType = ContentType.Password }
                    )
                }
            }
        }
    }
}

@Composable
private fun SplitTunnelingCardSection(
    config: ProxyConfig,
    isDisconnected: Boolean,
    selectedAppCount: Int,
    appList: List<AppInfo>,
    isAppsLoading: Boolean,
    selectedPreviewApps: List<AppInfo>,
    onConfigChange: (ProxyConfig) -> Unit,
    onOpenAppSelection: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        ),
        border = BorderStroke(
            1.dp,
            MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "分流模式",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (!isDisconnected) {
                    Text(
                        text = "断开连接后可调整",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Spacer(modifier = Modifier.height(10.dp))

            if (config.proxyMode == ProxyMode.BY_IP) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 10.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                painter = painterResource(R.drawable.ic_ui_error),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "检测到旧版按 IP 分流配置（暂未支持），请切换为分应用或全局模式后再连接。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                        if (isDisconnected) {
                            Spacer(modifier = Modifier.height(6.dp))
                            TextButton(
                                onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.BY_APP)) }
                            ) {
                                Text(
                                    text = "一键切换为分应用",
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                            }
                        }
                    }
                }
            }

            SingleChoiceSegmentedButtonRow(
                modifier = Modifier.fillMaxWidth()
            ) {
                SegmentedButton(
                    selected = config.proxyMode == ProxyMode.BY_APP,
                    onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.BY_APP)) },
                    enabled = isDisconnected,
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                    icon = {
                        SegmentedButtonDefaults.Icon(active = config.proxyMode == ProxyMode.BY_APP) {
                            Icon(
                                painter = painterResource(R.drawable.ic_ui_apps),
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    },
                    label = { Text("分应用") }
                )
                SegmentedButton(
                    selected = config.proxyMode == ProxyMode.ALL,
                    onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.ALL)) },
                    enabled = isDisconnected,
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                    icon = {
                        SegmentedButtonDefaults.Icon(active = config.proxyMode == ProxyMode.ALL) {
                            Icon(
                                painter = painterResource(R.drawable.ic_ui_public),
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    },
                    label = { Text("全局") }
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            when (config.proxyMode) {
                ProxyMode.BY_APP -> {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .clickable(enabled = isDisconnected) { onOpenAppSelection() }
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "代理应用白名单",
                                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = if (selectedAppCount == 0) {
                                        "请至少选择 1 个代理应用"
                                    } else {
                                        "已选 $selectedAppCount 个应用"
                                    },
                                    style = MaterialTheme.typography.bodySmall.merge(TabularDigitsStyle),
                                    color = if (selectedAppCount == 0 && isDisconnected) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }

                            if (isAppsLoading && appList.isEmpty()) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp
                                )
                            } else if (selectedPreviewApps.isNotEmpty()) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy((-6).dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    selectedPreviewApps.forEach { app ->
                                        key(app.packageName) {
                                            Box(
                                                modifier = Modifier
                                                    .size(28.dp)
                                                    .clip(CircleShape)
                                                    .background(MaterialTheme.colorScheme.surface)
                                                    .padding(2.dp)
                                            ) {
                                                AppIconImage(
                                                    packageName = app.packageName,
                                                    drawable = app.icon,
                                                    shape = CircleShape,
                                                    modifier = Modifier.fillMaxSize()
                                                )
                                            }
                                        }
                                    }
                                }
                                Spacer(modifier = Modifier.width(6.dp))
                            }

                            Icon(
                                painter = painterResource(R.drawable.ic_ui_chevron_right),
                                contentDescription = "选择代理应用",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                ProxyMode.ALL -> {
                    Text(
                        text = "全局模式下，除 WRDTun 自身外，所有应用的网络流量都将通过校园网隧道代理。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                ProxyMode.BY_IP -> {
                    Text(
                        text = "请选择上方“分应用”或“全局”以继续使用。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Preview(name = "Home Disconnected Light", showBackground = true)
@Preview(name = "Home Disconnected Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun HomeDisconnectedPreview() {
    WrdTunTheme {
        HomeScreenContent(
            vpnState = VpnStateManager.VpnState.DISCONNECTED,
            connectionMsg = "",
            lastError = null,
            connectedUser = null,
            traffic = TrafficStats(),
            config = ProxyConfig(allowedApps = listOf("com.android.chrome")),
            initialUser = "2023001001",
            initialPass = "secret",
            accountSyncNonce = 0,
            loginLockNonce = 0,
            savedAccounts = listOf(SavedAccount("2023001001", "secret")),
            appList = emptyList(),
            isAppsLoading = false,
            onClearError = {},
            onConfigChange = {},
            onConnect = { _, _ -> },
            onDisconnect = {},
            onOpenAccountSwitcher = {},
            onOpenGatewaySettings = {},
            onOpenAppSelection = {},
            onRequestBiometricUnlock = {}
        )
    }
}

@Preview(name = "Home Landscape Light", widthDp = 840, heightDp = 390, showBackground = true)
@Preview(
    name = "Home Landscape Dark",
    widthDp = 840,
    heightDp = 390,
    showBackground = true,
    uiMode = Configuration.UI_MODE_NIGHT_YES
)
@Composable
private fun HomeLandscapePreview() {
    WrdTunTheme {
        HomeScreenContent(
            vpnState = VpnStateManager.VpnState.CONNECTED,
            connectionMsg = "",
            lastError = null,
            connectedUser = "2023001001",
            traffic = TrafficStats(txSpeed = 48_128L, rxSpeed = 1_572_864L),
            config = ProxyConfig(proxyMode = ProxyMode.BY_APP, allowedApps = listOf("a", "b")),
            initialUser = "2023001001",
            initialPass = "secret",
            accountSyncNonce = 0,
            loginLockNonce = 0,
            savedAccounts = listOf(SavedAccount("2023001001", "secret")),
            appList = emptyList(),
            isAppsLoading = false,
            onClearError = {},
            onConfigChange = {},
            onConnect = { _, _ -> },
            onDisconnect = {},
            onOpenAccountSwitcher = {},
            onOpenGatewaySettings = {},
            onOpenAppSelection = {},
            onRequestBiometricUnlock = {}
        )
    }
}

@Preview(name = "Home Connecting Light", showBackground = true)
@Preview(name = "Home Connecting Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun HomeConnectingPreview() {
    WrdTunTheme {
        HomeScreenContent(
            vpnState = VpnStateManager.VpnState.CONNECTING,
            connectionMsg = "正在进行 CAS 认证与指纹校验...",
            lastError = null,
            connectedUser = null,
            traffic = TrafficStats(),
            config = ProxyConfig(proxyMode = ProxyMode.ALL),
            initialUser = "2023001001",
            initialPass = "secret",
            accountSyncNonce = 0,
            loginLockNonce = 0,
            savedAccounts = listOf(SavedAccount("2023001001", "secret")),
            appList = emptyList(),
            isAppsLoading = false,
            onClearError = {},
            onConfigChange = {},
            onConnect = { _, _ -> },
            onDisconnect = {},
            onOpenAccountSwitcher = {},
            onOpenGatewaySettings = {},
            onOpenAppSelection = {},
            onRequestBiometricUnlock = {}
        )
    }
}

@Preview(name = "Home First Launch Light", showBackground = true)
@Preview(name = "Home First Launch Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun HomeFirstLaunchPreview() {
    WrdTunTheme {
        HomeScreenContent(
            vpnState = VpnStateManager.VpnState.DISCONNECTED,
            connectionMsg = "",
            lastError = null,
            connectedUser = null,
            traffic = TrafficStats(),
            config = ProxyConfig(proxyMode = ProxyMode.BY_APP, allowedApps = emptyList()),
            initialUser = "",
            initialPass = "",
            accountSyncNonce = 0,
            loginLockNonce = 0,
            savedAccounts = emptyList(),
            appList = emptyList(),
            isAppsLoading = false,
            onClearError = {},
            onConfigChange = {},
            onConnect = { _, _ -> },
            onDisconnect = {},
            onOpenAccountSwitcher = {},
            onOpenGatewaySettings = {},
            onOpenAppSelection = {},
            onRequestBiometricUnlock = {}
        )
    }
}

@Preview(name = "Home Error & Legacy BY_IP Light", showBackground = true)
@Preview(name = "Home Error & Legacy BY_IP Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun HomeErrorLegacyByIpPreview() {
    WrdTunTheme {
        HomeScreenContent(
            vpnState = VpnStateManager.VpnState.DISCONNECTED,
            connectionMsg = "",
            lastError = "WebVPN 会话已过期，请重新登录",
            connectedUser = null,
            traffic = TrafficStats(),
            config = ProxyConfig(proxyMode = ProxyMode.BY_IP),
            initialUser = "2023001001",
            initialPass = "secret",
            accountSyncNonce = 0,
            loginLockNonce = 0,
            savedAccounts = listOf(SavedAccount("2023001001", "secret")),
            appList = emptyList(),
            isAppsLoading = false,
            onClearError = {},
            onConfigChange = {},
            onConnect = { _, _ -> },
            onDisconnect = {},
            onOpenAccountSwitcher = {},
            onOpenGatewaySettings = {},
            onOpenAppSelection = {},
            onRequestBiometricUnlock = {}
        )
    }
}
