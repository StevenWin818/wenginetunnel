package io.github.stevenwin818.wenginetunnel

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import webvpncore.Webvpncore
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class WebVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null
    private val executorService: ExecutorService = Executors.newFixedThreadPool(2)
    private lateinit var notificationHelper: NotificationHelper
    private var isRunning = false
    private val notificationManager by lazy { getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager }

    override fun onCreate() {
        super.onCreate()
        notificationHelper = NotificationHelper(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == "STOP") {
            stopVpn()
            return START_NOT_STICKY
        }

        val config = intent?.getParcelableExtra<ProxyConfig>("config") ?: ProxyConfig()
        val cookie = intent?.getStringExtra("cookie") ?: ""
        
        startForeground(NotificationHelper.NOTIFICATION_ID, notificationHelper.createNotification("WebVPN 正在连接..."))

        startVpn(config, cookie)
        return START_STICKY
    }

    private fun startVpn(config: ProxyConfig, cookie: String) {
        if (isRunning) return
        isRunning = true
        VpnStateManager.updateState(VpnStateManager.VpnState.CONNECTING)

        // 1. 初始化 Go 核心
        try {
            Webvpncore.initProxy(config.webvpnBaseUrl, cookie, config.userAgent)
        } catch (e: Exception) {
            Log.e("WebVpnService", "Init Go Proxy failed", e)
        }

        // 2. 启动本地代理服务器 (127.0.0.1:9999)
        executorService.submit {
            try {
                Log.i("WebVpnService", "Starting Go Proxy Server...")
                Webvpncore.startProxy("127.0.0.1:${config.localProxyPort}")
            } catch (e: Exception) {
                Log.e("WebVpnService", "Go Proxy Server error", e)
                stopVpn()
            }
        }

        // 3. 配置 VPN 隧道
        try {
            val builder = Builder()
                .setSession("WRD-Pass")
                .setMtu(1500)
                .addAddress("172.19.0.1", 24)
                .addDnsServer("8.8.8.8")

            // 根据配置实现分流逻辑
            when (config.proxyMode) {
                ProxyMode.ALL -> {
                    // 占位路由：仅拦截发往一个绝对不会用到的内网 IP 的流量，以此维持 VPN 存活
                    // 真实流量劫持全部依赖下方的 setHttpProxy
                    builder.addRoute("10.255.255.254", 32)
                    // 排除应用自身，防止死循环
                    builder.addDisallowedApplication(packageName)
                }
                ProxyMode.BY_APP -> {
                    builder.addRoute("10.255.255.254", 32)
                    config.allowedApps.forEach { appPackageName ->
                        if (appPackageName != packageName) {
                            try {
                                builder.addAllowedApplication(appPackageName)
                            } catch (e: Exception) {
                                Log.e("WebVpnService", "Package not found: $appPackageName")
                            }
                        }
                    }
                }
                ProxyMode.BY_IP -> {
                    // BY_IP 模式在纯 HTTP 代理下非常难实现，暂时移除此功能
                    // 以后引入了 tun2socks 才能真正实现 IP 段的底层劫持
                }
            }

            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                builder.setHttpProxy(android.net.ProxyInfo.buildDirectProxy("127.0.0.1", config.localProxyPort))
                Log.i("WebVpnService", "Configured HTTP Proxy to 127.0.0.1:${config.localProxyPort}")
            } else {
                Log.w("WebVpnService", "HTTP Proxy via VpnService requires Android 10+ (API 29+). Transparent proxy might not work fully without tun2socks.")
            }

            vpnInterface = builder.establish()
            Log.i("WebVpnService", "VPN Interface established with mode: ${config.proxyMode}")

            // 关键：连接成功后更新状态，并刷新通知栏
            VpnStateManager.updateState(VpnStateManager.VpnState.CONNECTED)
            val connectedNotification = notificationHelper.createNotification("WebVPN 已连接运行中")
            notificationManager.notify(NotificationHelper.NOTIFICATION_ID, connectedNotification)

        } catch (e: Exception) {
            Log.e("WebVpnService", "Establish TUN failed", e)
            stopVpn()
        }
    }

    private fun stopVpn() {
        isRunning = false
        
        try {
            Webvpncore.stopProxy()
        } catch (t: Throwable) {
            Log.e("WebVpnService", "Stop Go proxy failed", t)
        }

        try {
            vpnInterface?.close()
            vpnInterface = null
        } catch (t: Throwable) {
            Log.e("WebVpnService", "Close VPN interface failed", t)
        }

        // 关键：更新全局状态，撤销前台通知
        VpnStateManager.updateState(VpnStateManager.VpnState.DISCONNECTED)
        
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn() // 确保 Service 被系统杀死时也会断开
        super.onDestroy()
        executorService.shutdownNow()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }
}
