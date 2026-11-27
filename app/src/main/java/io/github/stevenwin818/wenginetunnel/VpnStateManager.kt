package io.github.stevenwin818.wenginetunnel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

data class TrafficStats(
    val txSpeed: Long = 0L, // 上行速度 (Byte/s)
    val rxSpeed: Long = 0L  // 下行速度 (Byte/s)
)

object VpnStateManager {
    // 代理软件的三种状态：未连接、连接中、已连接
    private val _vpnState = MutableStateFlow(VpnState.DISCONNECTED)
    val vpnState: StateFlow<VpnState> = _vpnState

    // 连接进度详情
    val connectionMsg = MutableStateFlow("")

    // 最近一次失败/断开的错误信息
    val lastError = MutableStateFlow<String?>(null)

    // 当前已连接的账号用户名
    val connectedUser = MutableStateFlow<String?>(null)

    // 流量状态
    val trafficStats = MutableStateFlow(TrafficStats())

    enum class VpnState {
        DISCONNECTED, CONNECTING, CONNECTED
    }

    fun setConnecting(message: String) {
        lastError.value = null
        connectionMsg.value = message
        _vpnState.value = VpnState.CONNECTING
    }

    fun setConnected(username: String?) {
        lastError.value = null
        connectionMsg.value = ""
        connectedUser.value = username
        _vpnState.value = VpnState.CONNECTED
    }

    fun setDisconnected(error: String? = null) {
        _vpnState.value = VpnState.DISCONNECTED
        trafficStats.value = TrafficStats()
        connectionMsg.value = ""
        connectedUser.value = null
        lastError.value = error
    }

    fun clearError() {
        lastError.value = null
    }

    fun isConnected() = _vpnState.value == VpnState.CONNECTED
}

// 辅助函数：格式化字节为 KB/MB/GB
fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "${bytes} B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(java.util.Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(java.util.Locale.US, "%.2f MB", mb)
    val gb = mb / 1024.0
    return String.format(java.util.Locale.US, "%.2f GB", gb)
}
