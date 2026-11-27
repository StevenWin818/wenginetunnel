package io.github.stevenwin818.wenginetunnel

import android.content.Context
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.gson.Gson
import java.security.MessageDigest

class SecurityManager(context: Context) {
    private val gson = Gson()
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val sharedPreferences = EncryptedSharedPreferences.create(
        context,
        "secure_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    private fun accountCookieKey(baseUrl: String, username: String): String {
        val normalized = "${baseUrl.trim().trimEnd('/')}|${username.trim()}"
        val digest = MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return "cookie_$hex"
    }

    fun saveCredentials(username: String, password: String) {
        sharedPreferences.edit {
            putString("username", username.trim())
            putString("password", password)
        }
    }

    fun getUsername(): String? = sharedPreferences.getString("username", null)
    fun getPassword(): String? = sharedPreferences.getString("password", null)

    fun saveConfig(config: ProxyConfig) {
        val json = gson.toJson(config)
        sharedPreferences.edit {
            putString("proxy_config", json)
        }
    }

    fun saveCookieForAccount(baseUrl: String, username: String, cookie: String) {
        val trimmedUser = username.trim()
        if (trimmedUser.isEmpty()) return
        sharedPreferences.edit {
            putString(accountCookieKey(baseUrl, trimmedUser), cookie)
            remove("webvpn_cookie")
        }
    }

    fun getCookieForAccount(baseUrl: String, username: String): String? {
        val trimmedUser = username.trim()
        if (trimmedUser.isEmpty()) return null
        val scopedCookie = sharedPreferences.getString(accountCookieKey(baseUrl, trimmedUser), null)
        if (!scopedCookie.isNullOrEmpty()) {
            return scopedCookie
        }
        // 仅在用户名和网关地址均完全一致时兼容旧版全局存储的 Cookie，严禁跨账号复用
        val legacyOwner = getUsername()?.trim()
        val legacyBase = getConfig().webvpnBaseUrl.trim().trimEnd('/')
        if (legacyOwner == trimmedUser && legacyBase == baseUrl.trim().trimEnd('/')) {
            return sharedPreferences.getString("webvpn_cookie", null)
        }
        return null
    }

    fun clearCookieForAccount(baseUrl: String, username: String) {
        val trimmedUser = username.trim()
        if (trimmedUser.isEmpty()) return
        sharedPreferences.edit {
            remove(accountCookieKey(baseUrl, trimmedUser))
            if (getUsername()?.trim() == trimmedUser) {
                remove("webvpn_cookie")
            }
        }
    }

    fun clearAllSessions() {
        val cookieKeys = sharedPreferences.all.keys.filter { it.startsWith("cookie_") }
        sharedPreferences.edit {
            remove("username")
            remove("password")
            remove("webvpn_cookie")
            cookieKeys.forEach { remove(it) }
        }
    }

    fun getConfig(): ProxyConfig {
        val json = sharedPreferences.getString("proxy_config", null)
        return if (json != null) {
            try {
                gson.fromJson(json, ProxyConfig::class.java)
            } catch (e: Exception) {
                ProxyConfig()
            }
        } else {
            ProxyConfig()
        }
    }

    fun clear() {
        sharedPreferences.edit { clear() }
    }
}
