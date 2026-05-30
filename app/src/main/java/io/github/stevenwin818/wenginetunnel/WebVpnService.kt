package io.github.stevenwin818.wenginetunnel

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
                    // 全局模式：拦截所有流量 (0.0.0.0/0)
                    builder.addRoute("0.0.0.0", 0)
                }
                ProxyMode.BY_APP -> {
                    // 按应用代理：只有选中的 App 流量进入 VPN
                    config.allowedApps.forEach { packageName ->
                        try {
                            builder.addAllowedApplication(packageName)
                        } catch (e: Exception) {
                            Log.e("WebVpnService", "Package not found: $packageName")
                        }
                    }
                    // 在此模式下，仍然需要路由支撑，通常添加全路由但仅限特定 App
                    builder.addRoute("0.0.0.0", 0)
                }
                ProxyMode.BY_IP -> {
                    // 按 IP 段代理：只有目标地址在白名单内的 IP 流量才进入 VPN
                    config.allowedIps.forEach { cidr ->
                        try {
                            val parts = cidr.split("/")
                            val ip = parts[0]
                            val mask = if (parts.size > 1) parts[1].toInt() else 32
                            builder.addRoute(ip, mask)
                        } catch (e: Exception) {
                            Log.e("WebVpnService", "Invalid CIDR: $cidr")
                        }
                    }
                }
            }

            // 排除应用自身，防止死循环
            builder.addDisallowedApplication(packageName)

            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                builder.setHttpProxy(android.net.ProxyInfo.buildDirectProxy("127.0.0.1", config.localProxyPort))
                Log.i("WebVpnService", "Configured HTTP Proxy to 127.0.0.1:${config.localProxyPort}")
            } else {
                Log.w("WebVpnService", "HTTP Proxy via VpnService requires Android 10+ (API 29+). Transparent proxy might not work fully without tun2socks.")
            }

            vpnInterface = builder.establish()
            Log.i("WebVpnService", "VPN Interface established with mode: ${config.proxyMode}")

        } catch (e: Exception) {
            Log.e("WebVpnService", "Establish TUN failed", e)
            stopVpn()
        }
    }

    private fun stopVpn() {
        isRunning = false
        try {
            Webvpncore.stopProxy()
            vpnInterface?.close()
            vpnInterface = null
        } catch (e: Exception) {
            Log.e("WebVpnService", "Stop VPN failed", e)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        super.onDestroy()
        executorService.shutdownNow()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }
}
