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

    // 新增：连接进度详情
    val connectionMsg = MutableStateFlow("")

    // 新增：流量状态
    val trafficStats = MutableStateFlow(TrafficStats())

    enum class VpnState {
        DISCONNECTED, CONNECTING, CONNECTED
    }

    fun updateState(newState: VpnState) {
        _vpnState.value = newState
        if (newState == VpnState.DISCONNECTED) {
            trafficStats.value = TrafficStats()
            connectionMsg.value = ""
        }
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
