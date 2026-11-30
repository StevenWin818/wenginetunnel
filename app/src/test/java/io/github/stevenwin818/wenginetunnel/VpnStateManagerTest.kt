package io.github.stevenwin818.wenginetunnel

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnStateManagerTest {

    @After
    fun tearDown() {
        VpnStateManager.setDisconnected()
    }

    @Test
    fun stateTransitionsUpdateFieldsAndResetCleanly() {
        VpnStateManager.setConnecting("正在准备登录...")
        assertEquals(VpnStateManager.VpnState.CONNECTING, VpnStateManager.vpnState.value)
        assertEquals("正在准备登录...", VpnStateManager.connectionMsg.value)
        assertNull(VpnStateManager.lastError.value)
        assertFalse(VpnStateManager.isConnected())

        VpnStateManager.setConnected("testuser01")
        assertEquals(VpnStateManager.VpnState.CONNECTED, VpnStateManager.vpnState.value)
        assertEquals("", VpnStateManager.connectionMsg.value)
        assertEquals("testuser01", VpnStateManager.connectedUser.value)
        assertTrue(VpnStateManager.isConnected())

        VpnStateManager.trafficStats.value = TrafficStats(txSpeed = 1024L, rxSpeed = 2048L)
        VpnStateManager.setDisconnected("连接已断开")
        assertEquals(VpnStateManager.VpnState.DISCONNECTED, VpnStateManager.vpnState.value)
        assertEquals("连接已断开", VpnStateManager.lastError.value)
        assertNull(VpnStateManager.connectedUser.value)
        assertEquals("", VpnStateManager.connectionMsg.value)
        assertEquals(TrafficStats(0L, 0L), VpnStateManager.trafficStats.value)
        assertFalse(VpnStateManager.isConnected())

        VpnStateManager.clearError()
        assertNull(VpnStateManager.lastError.value)
    }

    @Test
    fun loginInputValidationCatchesInvalidFieldsAndAcceptsValidOnes() {
        assertEquals(
            "请输入合法的 WebVPN 网关地址 (需以 http:// 或 https:// 开头)",
            LoginManager.validateInputs("v.guet.edu.cn", "https://cas.example.edu/login", "testuser01", "pass123")
        )
        assertEquals(
            "CAS 认证地址配置无效",
            LoginManager.validateInputs("https://v.guet.edu.cn", "cas.example.edu/login", "testuser01", "pass123")
        )
        assertEquals(
            "请输入用户名",
            LoginManager.validateInputs("https://v.guet.edu.cn", "https://cas.example.edu/login", "   ", "pass123")
        )
        assertEquals(
            "请输入密码",
            LoginManager.validateInputs("https://v.guet.edu.cn", "https://cas.example.edu/login", "testuser01", "")
        )
        assertNull(
            LoginManager.validateInputs(" https://v.guet.edu.cn/ ", " https://cas.example.edu/login ", " testuser01 ", "pass123")
        )
    }

    @Test
    fun formatBytesFormatsExpectedUnits() {
        assertEquals("512 B", formatBytes(512L))
        assertEquals("1.5 KB", formatBytes(1536L))
        assertEquals("2.00 MB", formatBytes(2L * 1024L * 1024L))
        assertEquals("1.50 GB", formatBytes((1.5 * 1024.0 * 1024.0 * 1024.0).toLong()))
    }
}
