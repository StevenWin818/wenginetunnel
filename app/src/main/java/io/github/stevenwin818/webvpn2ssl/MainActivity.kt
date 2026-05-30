package io.github.stevenwin818.webvpn2ssl

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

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

@Composable
fun Webvpn2sslTheme(content: @Composable () -> Unit) {
    val colorScheme = lightColorScheme(
        primary = MaterialTheme.colorScheme.primary,
        secondary = MaterialTheme.colorScheme.secondary,
        tertiary = MaterialTheme.colorScheme.tertiary
    )
    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}

class MainActivity : ComponentActivity() {
    private lateinit var securityManager: SecurityManager
    private lateinit var loginManager: LoginManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        securityManager = SecurityManager(this)
        loginManager = LoginManager(securityManager)

        setContent {
            Webvpn2sslTheme {
                var currentTab by remember { mutableIntStateOf(0) }
                var config by remember { mutableStateOf(securityManager.getConfig()) }
                var showMfaDialog by remember { mutableStateOf(false) }
                var mfaExecution by remember { mutableStateOf("") }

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
                                initialUser = securityManager.getUsername() ?: "",
                                initialPass = securityManager.getPassword() ?: "",
                                onConfigChange = { config = it; securityManager.saveConfig(it) },
                                onConnect = { user, pass ->
                                    lifecycleScope.launch {
                                        val casUrl = config.casLoginUrl
                                        when (val result = loginManager.login(config.webvpnBaseUrl, casUrl, user, pass)) {
                                            is LoginResult.Success -> startVpnService(config, result.cookie)
                                            is LoginResult.MfaRequired -> {
                                                mfaExecution = result.execution
                                                showMfaDialog = true
                                            }
                                            is LoginResult.Error -> Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_LONG).show()
                                        }
                                    }
                                },
                                onDisconnect = {
                                    val serviceIntent = Intent(this@MainActivity, WebVpnService::class.java).apply {
                                        action = "STOP"
                                    }
                                    startService(serviceIntent)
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
                            onDismiss = { showMfaDialog = false },
                            onSendSms = {
                                lifecycleScope.launch {
                                    val user = securityManager.getUsername() ?: ""
                                    if (loginManager.sendSms(user)) {
                                        Toast.makeText(this@MainActivity, "验证码已发送", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            },
                            onSubmit = { code ->
                                lifecycleScope.launch {
                                    when (val result = loginManager.submitMfa(mfaExecution, code)) {
                                        is LoginResult.Success -> {
                                            showMfaDialog = false
                                            startVpnService(config, result.cookie)
                                        }
                                        is LoginResult.Error -> Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_LONG).show()
                                        else -> {}
                                    }
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    private fun startVpnService(config: ProxyConfig, cookie: String) {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, 100)
        } else {
            val serviceIntent = Intent(this, WebVpnService::class.java).apply {
                putExtra("config", config)
                putExtra("cookie", cookie)
            }
            startForegroundService(serviceIntent)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) {
            Toast.makeText(this, "VPN 权限已获取，请再次点击连接", Toast.LENGTH_SHORT).show()
        }
    }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun LoginScreen(config: ProxyConfig, initialUser: String, initialPass: String, onConfigChange: (ProxyConfig) -> Unit, onConnect: (String, String) -> Unit, onDisconnect: () -> Unit) {
    var user by remember { mutableStateOf(initialUser) }
    var pass by remember { mutableStateOf(initialPass) }
    var passwordVisible by remember { mutableStateOf(false) }

    val autofill = LocalAutofill.current
    val autofillTree = LocalAutofillTree.current

    Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.Center) {
        Text("WebVPN2SSL", style = MaterialTheme.typography.headlineLarge)
        Spacer(modifier = Modifier.height(24.dp))
        
        TextField(
            value = config.webvpnBaseUrl, 
            onValueChange = { onConfigChange(config.copy(webvpnBaseUrl = it)) }, 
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
            onValueChange = { user = it }, 
            label = { Text("用户名") }, 
            modifier = Modifier
                .fillMaxWidth()
                .onGloballyPositioned { userAutofillNode.boundingBox = it.localBoundingBoxOf(it) }
                .onFocusChanged { if (it.isFocused) autofill?.requestAutofillForNode(userAutofillNode) else autofill?.cancelAutofillForNode(userAutofillNode) }
        )
        
        Spacer(modifier = Modifier.height(8.dp))
        
        // 密码输入框 (支持 Autofill Password + 掩码)
        val passAutofillNode = remember {
            AutofillNode(
                autofillTypes = listOf(AutofillType.Password),
                onFill = { pass = it }
            )
        }
        autofillTree += passAutofillNode

        TextField(
            value = pass, 
            onValueChange = { pass = it }, 
            label = { Text("密码") },
            visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            trailingIcon = {
                val image = if (passwordVisible) Icons.Filled.Visibility else Icons.Filled.VisibilityOff
                val description = if (passwordVisible) "隐藏密码" else "显示密码"
                IconButton(onClick = { passwordVisible = !passwordVisible }) {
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
            Button(onClick = { onConnect(user, pass) }, modifier = Modifier.weight(1f)) {
                Text("连接")
            }
            Spacer(modifier = Modifier.width(16.dp))
            Button(onClick = { onDisconnect() }, modifier = Modifier.weight(1f)) {
                Text("断开")
            }
        }
    }
}

@Composable
fun SplitSettingsScreen(config: ProxyConfig, onConfigChange: (ProxyConfig) -> Unit) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text("分流配置", style = MaterialTheme.typography.titleLarge)
        Spacer(modifier = Modifier.height(16.dp))
        
        Text("代理模式")
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = config.proxyMode == ProxyMode.ALL, onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.ALL)) })
            Text("全局")
            Spacer(modifier = Modifier.width(8.dp))
            RadioButton(selected = config.proxyMode == ProxyMode.BY_APP, onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.BY_APP)) })
            Text("分应用")
            Spacer(modifier = Modifier.width(8.dp))
            RadioButton(selected = config.proxyMode == ProxyMode.BY_IP, onClick = { onConfigChange(config.copy(proxyMode = ProxyMode.BY_IP)) })
            Text("按IP段")
        }

        Spacer(modifier = Modifier.height(16.dp))
        Text("名单 (包名/CIDR，每行一个)")
        TextField(
            value = config.allowedApps.joinToString("\n"),
            onValueChange = { 
                val list = it.split("\n").filter { s -> s.isNotBlank() }
                onConfigChange(config.copy(allowedApps = list))
            },
            modifier = Modifier.fillMaxWidth().weight(1f)
        )
    }
}

@Composable
fun MfaDialog(onDismiss: () -> Unit, onSendSms: () -> Unit, onSubmit: (String) -> Unit) {
    var code by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("安全验证") },
        text = {
            Column {
                Text("您的账号需要二次验证")
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextField(value = code, onValueChange = { code = it }, label = { Text("验证码") }, modifier = Modifier.weight(1f))
                    Button(onClick = onSendSms, modifier = Modifier.padding(start = 8.dp)) { Text("获取") }
                }
            }
        },
        confirmButton = { Button(onClick = { onSubmit(code) }) { Text("验证") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}
