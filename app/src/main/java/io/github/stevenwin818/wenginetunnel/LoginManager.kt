package io.github.stevenwin818.wenginetunnel

import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import webvpncore.Webvpncore
import java.util.concurrent.atomic.AtomicLong

sealed class LoginResult {
    data class Success(val cookie: String, val username: String) : LoginResult()
    data class MfaRequired(val execution: String, val username: String) : LoginResult()
    data class Error(val message: String) : LoginResult()
    data object Cancelled : LoginResult()
}

class LoginManager(private val securityManager: SecurityManager) {
    private val TAG = "LoginManager"

    companion object {
        fun validateInputs(baseUrl: String, casUrl: String, user: String, pass: String): String? {
            val normalizedBase = baseUrl.trim().trimEnd('/')
            val normalizedCas = casUrl.trim()
            val trimmedUser = user.trim()
            return when {
                !normalizedBase.startsWith("http://") && !normalizedBase.startsWith("https://") ->
                    "请输入合法的 WebVPN 网关地址 (需以 http:// 或 https:// 开头)"
                !normalizedCas.startsWith("http://") && !normalizedCas.startsWith("https://") ->
                    "CAS 认证地址配置无效"
                trimmedUser.isEmpty() -> "请输入用户名"
                pass.isEmpty() -> "请输入密码"
                else -> null
            }
        }
    }

    private data class PendingMfa(
        val attempt: Long,
        val baseUrl: String,
        val user: String,
        val pass: String
    )

    private val attemptSeq = AtomicLong(0L)
    @Volatile
    private var pendingMfa: PendingMfa? = null

    private fun isStale(seq: Long, active: Boolean): Boolean = !active || attemptSeq.get() != seq

    private fun clearPendingForAttempt(seq: Long) {
        if (attemptSeq.get() == seq) {
            pendingMfa = null
        }
    }

    private fun commitAuthSuccess(
        seq: Long,
        active: Boolean,
        baseUrl: String,
        user: String,
        pass: String,
        cookie: String,
        emptyErrMsg: String,
        successStatusMsg: String
    ): LoginResult {
        if (cookie.isBlank()) {
            return failLoginForAttempt(seq, emptyErrMsg)
        }
        synchronized(this) {
            if (isStale(seq, active)) {
                return LoginResult.Cancelled
            }
            securityManager.saveCredentials(user, pass)
            securityManager.saveCookieForAccount(baseUrl, user, cookie)
            clearPendingForAttempt(seq)
        }
        VpnStateManager.connectionMsg.value = successStatusMsg
        return LoginResult.Success(cookie, user)
    }

    private fun failLoginForAttempt(seq: Long, msg: String, resetGoSession: Boolean = true): LoginResult {
        if (attemptSeq.get() != seq) {
            return LoginResult.Cancelled
        }
        clearPendingForAttempt(seq)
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

        val validationError = validateInputs(normalizedBase, normalizedCas, trimmedUser, pass)
        if (validationError != null) {
            pendingMfa = null
            VpnStateManager.setDisconnected(validationError)
            return@withContext LoginResult.Error(validationError)
        }

        val myAttempt = attemptSeq.incrementAndGet()
        try {
            VpnStateManager.setConnecting("正在进行 CAS 认证与指纹校验...")

            // 登录新回合前先清理 Go 核心中可能残留的上一账号会话状态
            runCatching { Webvpncore.resetSession() }

            // 严格按 (网关地址, 用户名) 隔离读取历史 Cookie，绝不复用上一账号凭证
            val prevCookie = securityManager.getCookieForAccount(normalizedBase, trimmedUser) ?: ""

            if (attemptSeq.get() == myAttempt) {
                pendingMfa = PendingMfa(myAttempt, normalizedBase, trimmedUser, pass)
            }

            // 调用 Go 层的 CasLoginStart（阻塞 JNI 调用）
            val status = Webvpncore.casLoginStart(
                normalizedCas, trimmedUser, pass, normalizedBase,
                userAgent,
                prevCookie
            )

            // 若等待 JNI 期间已取消或发起了更新的登录，丢弃过期结果避免污染新会话
            if (isStale(myAttempt, isActive)) {
                return@withContext LoginResult.Cancelled
            }

            // Go 侧返回的是 (status, exec, error)
            when (status.status) {
                "SUCCESS" -> commitAuthSuccess(
                    seq = myAttempt,
                    active = isActive,
                    baseUrl = normalizedBase,
                    user = trimmedUser,
                    pass = pass,
                    cookie = status.execution,
                    emptyErrMsg = "认证未返回有效凭证，请重试",
                    successStatusMsg = "认证成功，正在启动隧道..."
                )
                "NEED_MFA" -> {
                    VpnStateManager.connectionMsg.value = "等待二次短信验证..."
                    LoginResult.MfaRequired(status.execution, trimmedUser)
                }
                else -> failLoginForAttempt(myAttempt, "登录失败: ${status.status}")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (isStale(myAttempt, isActive)) {
                return@withContext LoginResult.Cancelled
            }
            Log.e(TAG, "Login exception", e)
            failLoginForAttempt(myAttempt, e.message ?: "登录失败")
        }
    }

    suspend fun sendSms(): Result<Unit> = withContext(Dispatchers.IO) {
        val user = pendingMfa?.user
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
        val mfa = pendingMfa
        if (mfa == null || mfa.baseUrl.isBlank() || mfa.user.isBlank()) {
            val msg = "MFA 会话已失效，请重新登录"
            VpnStateManager.setDisconnected(msg)
            return@withContext LoginResult.Error(msg)
        }

        try {
            val cookie = Webvpncore.casLoginSubmitMfa(execution, trimmedCode, true, true)
            if (isStale(mfa.attempt, isActive)) {
                return@withContext LoginResult.Cancelled
            }
            if (cookie.isBlank()) {
                return@withContext LoginResult.Error("二次认证返回空凭证")
            }
            commitAuthSuccess(
                seq = mfa.attempt,
                active = isActive,
                baseUrl = mfa.baseUrl,
                user = mfa.user,
                pass = mfa.pass,
                cookie = cookie,
                emptyErrMsg = "二次认证返回空凭证",
                successStatusMsg = "二次认证成功，正在启动隧道..."
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (isStale(mfa.attempt, isActive)) {
                return@withContext LoginResult.Cancelled
            }
            Log.e(TAG, "Submit MFA exception", e)
            LoginResult.Error(e.message ?: "验证码校验失败")
        }
    }

    suspend fun cancelMfa() = withContext(Dispatchers.IO) {
        attemptSeq.incrementAndGet()
        pendingMfa = null
        runCatching { Webvpncore.resetSession() }
        VpnStateManager.setDisconnected()
    }
}
