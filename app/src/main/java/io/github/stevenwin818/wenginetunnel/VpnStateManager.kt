package io.github.stevenwin818.wenginetunnel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

object VpnStateManager {
    // 代理软件的三种状态：未连接、连接中、已连接
    private val _vpnState = MutableStateFlow(VpnState.DISCONNECTED)
    val vpnState: StateFlow<VpnState> = _vpnState

    enum class VpnState {
        DISCONNECTED, CONNECTING, CONNECTED
    }

    fun updateState(newState: VpnState) {
        _vpnState.value = newState
    }
    
    fun isConnected() = _vpnState.value == VpnState.CONNECTED
}
