package io.github.stevenwin818.wenginetunnel

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import webvpncore.Webvpncore

sealed class LoginResult {
    data class Success(val cookie: String, val username: String) : LoginResult()
    data class MfaRequired(val execution: String, val username: String) : LoginResult()
    data class Error(val message: String) : LoginResult()
}

class LoginManager(private val securityManager: SecurityManager) {
    private val TAG = "LoginManager"

    @Volatile private var pendingBaseUrl: String? = null
    @Volatile private var pendingUser: String? = null
    @Volatile private var pendingPass: String? = null

    private fun clearPending() {
        pendingBaseUrl = null
        pendingUser = null
        pendingPass = null
    }

    private fun failLogin(msg: String, resetGoSession: Boolean = true): LoginResult.Error {
        clearPending()
        if (resetGoSession) {
            runCatching { Webvpncore.resetSession() }
        }
        VpnStateManager.setDisconnected(msg)
        return LoginResult.Error(msg)
    }

    suspend fun login(
        baseUrl: String,
        casUrl: String,
        user: String,
        pass: String,
        userAgent: String = ""
    ): LoginResult = withContext(Dispatchers.IO) {
        val normalizedBase = baseUrl.trim().trimEnd('/')
        val normalizedCas = casUrl.trim()
        val trimmedUser = user.trim()

        val validationError = when {
            !normalizedBase.startsWith("http://") && !normalizedBase.startsWith("https://") ->
                "请输入合法的 WebVPN 网关地址 (需以 http:// 或 https:// 开头)"
            !normalizedCas.startsWith("http://") && !normalizedCas.startsWith("https://") ->
                "CAS 认证地址配置无效"
            trimmedUser.isEmpty() -> "请输入用户名"
            pass.isEmpty() -> "请输入密码"
            else -> null
        }
        if (validationError != null) {
            return@withContext failLogin(validationError, resetGoSession = false)
        }

        try {
            VpnStateManager.setConnecting("正在进行 CAS 认证与指纹校验...")

            // 登录新回合前先清理 Go 核心中可能残留的上一账号会话状态
            runCatching { Webvpncore.resetSession() }

            // 严格按 (网关地址, 用户名) 隔离读取历史 Cookie，绝不复用上一账号凭证
            val prevCookie = securityManager.getCookieForAccount(normalizedBase, trimmedUser) ?: ""

            pendingBaseUrl = normalizedBase
            pendingUser = trimmedUser
            pendingPass = pass

            // 调用 Go 层的 CasLoginStart
            val status = Webvpncore.casLoginStart(
                normalizedCas, trimmedUser, pass, normalizedBase,
                userAgent,
                prevCookie
            )

            // Go 侧返回的是 (status, exec, error)
            when (status.status) {
                "SUCCESS" -> {
                    val cookie = status.execution
                    if (cookie.isBlank()) {
                        return@withContext failLogin("认证未返回有效凭证，请重试")
                    }
                    securityManager.saveCredentials(trimmedUser, pass)
                    securityManager.saveCookieForAccount(normalizedBase, trimmedUser, cookie)
                    clearPending()
                    VpnStateManager.connectionMsg.value = "认证成功，正在启动隧道..."
                    LoginResult.Success(cookie, trimmedUser)
                }
                "NEED_MFA" -> {
                    VpnStateManager.connectionMsg.value = "等待二次短信验证..."
                    LoginResult.MfaRequired(status.execution, trimmedUser)
                }
                else -> failLogin("登录失败: ${status.status}")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Login exception", e)
            failLogin(e.message ?: "登录失败")
        }
    }

    suspend fun sendSms(): Result<Unit> = withContext(Dispatchers.IO) {
        val user = pendingUser
        if (user.isNullOrBlank()) {
            return@withContext Result.failure(IllegalStateException("MFA 会话已失效，请重新登录"))
        }
        runCatching { Webvpncore.casSendSmsCode(user) }
    }

    suspend fun submitMfa(execution: String, code: String): LoginResult = withContext(Dispatchers.IO) {
        val trimmedCode = code.trim()
        if (trimmedCode.isEmpty()) {
            return@withContext LoginResult.Error("请输入短信验证码")
        }
        val baseUrl = pendingBaseUrl
        val user = pendingUser
        val pass = pendingPass
        if (baseUrl.isNullOrBlank() || user.isNullOrBlank() || pass == null) {
            val msg = "MFA 会话已失效，请重新登录"
            VpnStateManager.setDisconnected(msg)
            return@withContext LoginResult.Error(msg)
        }

        try {
            val cookie = Webvpncore.casLoginSubmitMfa(execution, trimmedCode, true, true)
            if (cookie.isBlank()) {
                return@withContext LoginResult.Error("二次认证返回空凭证")
            }
            securityManager.saveCredentials(user, pass)
            securityManager.saveCookieForAccount(baseUrl, user, cookie)
            clearPending()
            VpnStateManager.connectionMsg.value = "二次认证成功，正在启动隧道..."
            LoginResult.Success(cookie, user)
        } catch (e: Exception) {
            Log.e(TAG, "Submit MFA exception", e)
            LoginResult.Error(e.message ?: "验证码校验失败")
        }
    }

    suspend fun cancelMfa() = withContext(Dispatchers.IO) {
        clearPending()
        runCatching { Webvpncore.resetSession() }
        VpnStateManager.setDisconnected()
    }
}
