package io.github.stevenwin818.wenginetunnel

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.content.IntentCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import webvpncore.SessionCallback
import webvpncore.Webvpncore
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

class WebVpnService : VpnService() {
    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null
    private lateinit var notificationHelper: NotificationHelper
    private lateinit var securityManager: SecurityManager
    private val isRunning = AtomicBoolean(false)
    private val notificationManager by lazy { getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager }

    private val serviceScope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private var currentStartSeq: Long = 0L
    @Volatile
    private var startJob: Job? = null
    @Volatile
    private var trafficJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        notificationHelper = NotificationHelper(this)
        securityManager = SecurityManager(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            Log.w("WebVpnService", "Service restarted with null intent, stopping safely")
            stopVpn()
            return START_NOT_STICKY
        }

        val action = intent.action
        if (action == "STOP") {
            stopVpn()
            return START_NOT_STICKY
        }

        val stopPendingIntent = createStopPendingIntent()
        if (isRunning.get()) {
            val statusText = if (VpnStateManager.isConnected()) "WebVPN 已连接" else "WebVPN 正在连接..."
            enterForeground(statusText, stopPendingIntent)
            Log.w("WebVpnService", "onStartCommand ignored because service is already running")
            return START_NOT_STICKY
        }

        val config = IntentCompat.getParcelableExtra(intent, "config", ProxyConfig::class.java) ?: ProxyConfig()
        val cookie = intent.getStringExtra("cookie") ?: ""
        val username = intent.getStringExtra("username") ?: ""
        enterForeground("WebVPN 正在连接...", stopPendingIntent)

        startVpn(config, cookie, username)
        return START_NOT_STICKY
    }

    private fun enterForeground(statusText: String, stopPendingIntent: PendingIntent) {
        val notification = notificationHelper.createNotification(statusText, stopPendingIntent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NotificationHelper.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NotificationHelper.NOTIFICATION_ID, notification)
        }
    }

    private fun startVpn(config: ProxyConfig, cookie: String, username: String) {
        val mySeq = synchronized(this) {
            if (!isRunning.compareAndSet(false, true)) {
                Log.w("WebVpnService", "startVpn ignored because service is already running")
                return
            }
            ++currentStartSeq
        }

        VpnStateManager.setConnecting("正在校验连接参数...")

        startJob = serviceScope.launch(Dispatchers.IO) {
            try {
                // 清理历史版本残留的明文 Cookie 文件
                runCatching { File(filesDir, "webvpn_cookie.txt").delete() }

                val baseUrl = config.webvpnBaseUrl.trim().trimEnd('/')
                if (cookie.isBlank() || baseUrl.isEmpty()) {
                    stopVpnForSeq(mySeq, "登录凭证或网关地址为空，请重新登录")
                    return@launch
                }

                if (config.proxyMode == ProxyMode.BY_IP) {
                    stopVpnForSeq(mySeq, "按 IP 段分流模式暂未支持，请切换为全局或分应用模式")
                    return@launch
                }

                val filteredAllowedApps = config.allowedApps.filter { it.isNotBlank() && it != packageName }
                if (config.proxyMode == ProxyMode.BY_APP && filteredAllowedApps.isEmpty()) {
                    stopVpnForSeq(mySeq, "分应用模式下请至少选择一个需要代理的应用")
                    return@launch
                }

                if (!isCurrentStart(mySeq)) return@launch

                // 1. 注册 Go -> Android 状态回调并初始化 Go 代理底座
                VpnStateManager.connectionMsg.value = "正在初始化 Go 代理底座..."
                Webvpncore.setSessionCallback(object : SessionCallback {
                    override fun onCookieUpdated(newCookie: String?) {
                        if (isCurrentStart(mySeq) && !newCookie.isNullOrBlank() && username.isNotBlank()) {
                            securityManager.saveCookieForAccount(baseUrl, username, newCookie)
                        }
                    }

                    override fun onSessionExpired(reason: String?) {
                        Log.w("WebVpnService", "Session expired callback: $reason")
                        stopVpnForSeq(mySeq, reason?.takeIf { it.isNotBlank() } ?: "WebVPN 会话已过期，请重新登录")
                    }

                    override fun onProxyError(errMsg: String?) {
                        Log.e("WebVpnService", "Proxy error callback: $errMsg")
                        stopVpnForSeq(mySeq, "本地代理异常停止: ${errMsg ?: "未知错误"}")
                    }
                })

                runCatching { Webvpncore.stopProxy() }
                if (abortIfStale(mySeq)) return@launch
                Webvpncore.initProxy(baseUrl, cookie, config.userAgent)

                // 2. 同步绑定并启动本地代理服务器
                VpnStateManager.connectionMsg.value = "正在启动代理通道..."
                Log.i("WebVpnService", "Starting Go Proxy Server on 127.0.0.1:${config.localProxyPort}...")
                Webvpncore.startProxy("127.0.0.1:${config.localProxyPort}")
                if (abortIfStale(mySeq)) return@launch

                // 3. 配置并建立系统 VPN 隧道（保留系统底层默认 DNS，避免强行覆盖 8.8.8.8 破坏国内/校园网解析）
                VpnStateManager.connectionMsg.value = "正在配置系统 VPN 隧道..."
                val builder = Builder()
                    .setSession("WRD-Pass")
                    .setMtu(1500)
                    .addAddress("172.19.0.1", 24)

                when (config.proxyMode) {
                    ProxyMode.ALL -> {
                        builder.addRoute("10.255.255.254", 32)
                        builder.addDisallowedApplication(packageName)
                    }
                    ProxyMode.BY_APP -> {
                        builder.addRoute("10.255.255.254", 32)
                        var addedCount = 0
                        filteredAllowedApps.forEach { appPackageName ->
                            try {
                                builder.addAllowedApplication(appPackageName)
                                addedCount++
                            } catch (e: Exception) {
                                Log.e("WebVpnService", "Package not found: $appPackageName")
                            }
                        }
                        if (addedCount == 0) {
                            stopVpnForSeq(mySeq, "所选代理应用均未安装或不可用，无法建立分应用隧道")
                            return@launch
                        }
                    }
                    ProxyMode.BY_IP -> Unit
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setHttpProxy(android.net.ProxyInfo.buildDirectProxy("127.0.0.1", config.localProxyPort))
                    Log.i("WebVpnService", "Configured HTTP Proxy to 127.0.0.1:${config.localProxyPort}")
                } else {
                    Log.w("WebVpnService", "HTTP Proxy via VpnService requires Android 10+ (API 29+).")
                }

                val tun = builder.establish()
                if (tun == null) {
                    stopVpnForSeq(mySeq, "建立系统 VPN 隧道失败，请确认 VPN 权限有效且无其他冲突 VPN")
                    return@launch
                }

                val committed = synchronized(this@WebVpnService) {
                    if (!isRunning.get() || currentStartSeq != mySeq) {
                        false
                    } else {
                        vpnInterface = tun
                        Log.i("WebVpnService", "VPN Interface established with mode: ${config.proxyMode}")
                        // 在同一把锁内提交 CONNECTED 状态并启动流量通知，消除与 stopVpn 的锁外竞态
                        VpnStateManager.setConnected(username.ifBlank { null })
                        startTrafficNotification(mySeq)
                        true
                    }
                }
                if (!committed) {
                    runCatching { tun.close() }
                    cleanupGoProxyIfIdle(mySeq)
                    return@launch
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("WebVpnService", "Start VPN failed", e)
                stopVpnForSeq(mySeq, "启动连接失败: ${e.message ?: "未知错误"}")
            }
        }
    }

    @Synchronized
    private fun isCurrentStart(seq: Long): Boolean = isRunning.get() && currentStartSeq == seq

    private fun abortIfStale(seq: Long): Boolean {
        if (isCurrentStart(seq)) return false
        cleanupGoProxyIfIdle(seq)
        return true
    }

    @Synchronized
    private fun stopVpnForSeq(seq: Long, errorMsg: String? = null) {
        if (currentStartSeq == seq) {
            stopVpn(errorMsg)
        }
    }

    @Synchronized
    private fun cleanupGoProxyIfIdle(staleSeq: Long) {
        if (isRunning.get() && currentStartSeq != staleSeq) {
            return
        }
        cleanupGoProxyOnly()
    }

    private fun cleanupGoProxyOnly() {
        try {
            Webvpncore.setSessionCallback(null)
            Webvpncore.stopProxy()
        } catch (t: Throwable) {
            Log.e("WebVpnService", "Stop Go proxy failed", t)
        }
    }

    @Synchronized
    private fun stopVpn(errorMsg: String? = null) {
        val wasRunning = isRunning.getAndSet(false)
        currentStartSeq += 1L
        startJob?.cancel()
        startJob = null
        trafficJob?.cancel()
        trafficJob = null

        cleanupGoProxyOnly()

        try {
            vpnInterface?.close()
            vpnInterface = null
        } catch (t: Throwable) {
            Log.e("WebVpnService", "Close VPN interface failed", t)
        }

        if (errorMsg != null || wasRunning || VpnStateManager.vpnState.value != VpnStateManager.VpnState.DISCONNECTED) {
            VpnStateManager.setDisconnected(errorMsg)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }

        stopSelf()
    }

    override fun onDestroy() {
        stopVpn() // 确保 Service 被系统杀死时也会断开
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopVpn("系统已收回 VPN 权限")
        super.onRevoke()
    }

    private fun createStopPendingIntent(): PendingIntent {
        val stopIntent = Intent(this, WebVpnService::class.java).apply {
            action = "STOP"
        }
        return PendingIntent.getService(this, 0, stopIntent, PendingIntent.FLAG_IMMUTABLE)
    }

    private fun readUidTraffic(): Pair<Long, Long> {
        val uid = android.os.Process.myUid()
        val unsupported = android.net.TrafficStats.UNSUPPORTED.toLong()
        val tx = android.net.TrafficStats.getUidTxBytes(uid).let { if (it == unsupported) 0L else it }
        val rx = android.net.TrafficStats.getUidRxBytes(uid).let { if (it == unsupported) 0L else it }
        return tx to rx
    }

    private fun startTrafficNotification(seq: Long) {
        trafficJob?.cancel()
        val stopPendingIntent = createStopPendingIntent()

        trafficJob = serviceScope.launch {
            var (lastTx, lastRx) = readUidTraffic()

            while (isCurrentStart(seq) && VpnStateManager.isConnected()) {
                delay(1000L)
                val (currentTx, currentRx) = readUidTraffic()

                val txSpeed = if (currentTx >= lastTx) currentTx - lastTx else 0L
                val rxSpeed = if (currentRx >= lastRx) currentRx - lastRx else 0L

                lastTx = currentTx
                lastRx = currentRx

                val stats = TrafficStats(txSpeed, rxSpeed)
                if (!isCurrentStart(seq) || !VpnStateManager.isConnected()) break
                VpnStateManager.trafficStats.value = stats

                // 更新通知栏
                val contentText = "↑ ${formatBytes(stats.txSpeed)}/s   ↓ ${formatBytes(stats.rxSpeed)}/s"
                val updatedNotification = notificationHelper.createNotification(contentText, stopPendingIntent)
                notificationManager.notify(NotificationHelper.NOTIFICATION_ID, updatedNotification)
            }
        }
    }
}
