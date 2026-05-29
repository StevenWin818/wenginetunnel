package io.github.stevenwin818.webvpn2ssl

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import webvpncore.Webvpncore

sealed class LoginResult {
    data class Success(val cookie: String) : LoginResult()
    data class MfaRequired(val execution: String) : LoginResult()
    data class Error(val message: String) : LoginResult()
}

class LoginManager(private val securityManager: SecurityManager) {
    private val TAG = "LoginManager"

    suspend fun login(baseUrl: String, casUrl: String, user: String, pass: String): LoginResult = withContext(Dispatchers.IO) {
        try {
            // 获取之前存储的 Cookie (用于设备信任/免密)
            val prevCookie = securityManager.getCookie() ?: ""

            // 调用 Go 层的 CasLoginStart
            val status = Webvpncore.casLoginStart(
                casUrl, user, pass, baseUrl, 
                "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/120.0.0.0", 
                prevCookie
            )
            
            // Go 侧返回的是 (status, exec, error)
            when (status.status) {
                "SUCCESS" -> {
                    val cookie = status.execution
                    securityManager.saveCredentials(user, pass)
                    securityManager.saveCookie(cookie)
                    LoginResult.Success(cookie)
                }
                "NEED_MFA" -> LoginResult.MfaRequired(status.execution)
                else -> LoginResult.Error("Login failed: ${status.status}")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Login exception", e)
            LoginResult.Error(e.message ?: "Unknown error")
        }
    }

    suspend fun sendSms(username: String): Boolean = withContext(Dispatchers.IO) {
        runCatching { Webvpncore.casSendSmsCode(username) }.isSuccess
    }

    suspend fun submitMfa(execution: String, code: String): LoginResult = withContext(Dispatchers.IO) {
        try {
            val cookie = Webvpncore.casLoginSubmitMfa(execution, code, true, true)
            securityManager.saveCookie(cookie)
            LoginResult.Success(cookie)
        } catch (e: Exception) {
            LoginResult.Error(e.message ?: "MFA failed")
        }
    }
}
