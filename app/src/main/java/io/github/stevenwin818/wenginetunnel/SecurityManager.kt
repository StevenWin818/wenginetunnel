package io.github.stevenwin818.wenginetunnel

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.annotations.SerializedName
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.MessageDigest

data class SavedAccount(
    @SerializedName("username") val username: String,
    @SerializedName("password") val password: String,
    @SerializedName("lastUsedAt") val lastUsedAt: Long = System.currentTimeMillis()
)

class SecurityManager(context: Context) {
    private val appContext = context.applicationContext
    private val gson = Gson()
    private val prefsName = "secure_prefs"
    private val sharedPreferences: SharedPreferences = createEncryptedPrefs(appContext)

    private fun createEncryptedPrefs(context: Context): SharedPreferences {
        fun build(): SharedPreferences {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                context,
                prefsName,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        }
        return try {
            build()
        } catch (e: Exception) {
            if (e is GeneralSecurityException || e is IOException) {
                Log.w("SecurityManager", "EncryptedSharedPreferences corrupted or Keystore changed, resetting", e)
                context.deleteSharedPreferences(prefsName)
                build()
            } else {
                throw e
            }
        }
    }

    private fun accountCookieKey(baseUrl: String, username: String): String {
        val normalized = "${baseUrl.trim().trimEnd('/')}|${username.trim()}"
        val digest = MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return "cookie_$hex"
    }

    private fun <T : Any> nonNull(value: T?, fallback: T): T = value ?: fallback

    private fun safeNonBlankList(list: List<String>?, fallback: List<String>): List<String> {
        val source = list ?: return fallback
        return source.mapNotNull { item ->
            nonNull(item, "").takeIf { it.isNotBlank() }
        }
    }

    fun getSavedAccounts(): List<SavedAccount> {
        val json = sharedPreferences.getString("saved_accounts", null)
        if (json != null) {
            if (json.isBlank()) return emptyList()
            return try {
                val array = gson.fromJson(json, Array<SavedAccount>::class.java) ?: return emptyList()
                array.asSequence()
                    .mapNotNull { item ->
                        val user = nonNull(item.username, "").trim()
                        if (user.isEmpty()) {
                            null
                        } else {
                            SavedAccount(
                                username = user,
                                password = nonNull(item.password, ""),
                                lastUsedAt = item.lastUsedAt
                            )
                        }
                    }
                    .sortedByDescending { it.lastUsedAt }
                    .toList()
            } catch (e: Exception) {
                Log.w("SecurityManager", "Failed to parse saved_accounts", e)
                emptyList()
            }
        }
        // 仅在 saved_accounts 尚未初始化时迁移旧版单账号记录，避免异常时覆盖已有账号列表
        val legacyUser = getUsername()?.trim()
        val legacyPass = getPassword() ?: ""
        if (!legacyUser.isNullOrEmpty()) {
            val migrated = listOf(SavedAccount(legacyUser, legacyPass))
            persistSavedAccounts(migrated)
            return migrated
        }
        return emptyList()
    }

    private fun persistSavedAccounts(accounts: List<SavedAccount>) {
        sharedPreferences.edit {
            putString("saved_accounts", gson.toJson(accounts.sortedByDescending { it.lastUsedAt }))
        }
    }

    fun saveCredentials(username: String, password: String) {
        val trimmedUser = username.trim()
        if (trimmedUser.isEmpty()) return
        val updated = getSavedAccounts()
            .filterNot { it.username == trimmedUser } +
            SavedAccount(trimmedUser, password, System.currentTimeMillis())

        sharedPreferences.edit {
            putString("username", trimmedUser)
            putString("password", password)
            putString("saved_accounts", gson.toJson(updated.sortedByDescending { it.lastUsedAt }))
        }
    }

    fun selectAccount(username: String): SavedAccount? {
        val trimmedUser = username.trim()
        val current = getSavedAccounts()
        val target = current.firstOrNull { it.username == trimmedUser } ?: return null
        val updatedTarget = target.copy(lastUsedAt = System.currentTimeMillis())
        val updatedList = current.filterNot { it.username == trimmedUser } + updatedTarget
        sharedPreferences.edit {
            putString("username", updatedTarget.username)
            putString("password", updatedTarget.password)
            putString("saved_accounts", gson.toJson(updatedList.sortedByDescending { it.lastUsedAt }))
        }
        return updatedTarget
    }

    fun removeAccount(baseUrl: String, username: String): List<SavedAccount> {
        val trimmedUser = username.trim()
        clearCookieForAccount(baseUrl, trimmedUser)
        val remaining = getSavedAccounts()
            .filterNot { it.username == trimmedUser }
            .sortedByDescending { it.lastUsedAt }

        val wasActive = getUsername()?.trim() == trimmedUser
        sharedPreferences.edit {
            putString("saved_accounts", gson.toJson(remaining))
            if (wasActive) {
                val next = remaining.firstOrNull()
                if (next != null) {
                    putString("username", next.username)
                    putString("password", next.password)
                } else {
                    remove("username")
                    remove("password")
                }
            }
        }
        return remaining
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
            remove("saved_accounts")
            cookieKeys.forEach { remove(it) }
        }
    }

    private fun sanitizeConfig(parsed: ProxyConfig?): ProxyConfig {
        val defaults = ProxyConfig()
        if (parsed == null) return defaults
        return ProxyConfig(
            webvpnBaseUrl = nonNull(parsed.webvpnBaseUrl, "").takeIf { it.isNotBlank() } ?: defaults.webvpnBaseUrl,
            casLoginUrl = nonNull(parsed.casLoginUrl, "").takeIf { it.isNotBlank() } ?: defaults.casLoginUrl,
            userAgent = nonNull(parsed.userAgent, "").takeIf { it.isNotBlank() } ?: defaults.userAgent,
            proxyMode = nonNull(parsed.proxyMode, defaults.proxyMode),
            allowedApps = safeNonBlankList(parsed.allowedApps, defaults.allowedApps),
            allowedIps = safeNonBlankList(parsed.allowedIps, defaults.allowedIps),
            allowedDomains = safeNonBlankList(parsed.allowedDomains, defaults.allowedDomains),
            localProxyPort = parsed.localProxyPort.takeIf { it in 1..65535 } ?: defaults.localProxyPort
        )
    }

    private fun recoverLegacyObfuscatedConfig(obj: JsonObject): ProxyConfig {
        val defaults = ProxyConfig()
        var webvpnBase = defaults.webvpnBaseUrl
        var casUrl = defaults.casLoginUrl
        var ua = defaults.userAgent
        var mode = defaults.proxyMode
        var apps = defaults.allowedApps
        var ips = defaults.allowedIps
        var port = defaults.localProxyPort

        val packageRegex = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")
        val cidrRegex = Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+$")

        for ((_, el) in obj.entrySet()) {
            when {
                el.isJsonPrimitive && el.asJsonPrimitive.isString -> {
                    val str = el.asString.trim()
                    when {
                        str == "ALL" || str == "BY_APP" || str == "BY_IP" ->
                            mode = ProxyMode.valueOf(str)
                        (str.startsWith("http://") || str.startsWith("https://")) && str.contains("/authserver/") ->
                            casUrl = str
                        str.startsWith("http://") || str.startsWith("https://") ->
                            webvpnBase = str
                        str.contains("Mozilla/") ->
                            ua = str
                    }
                }
                el.isJsonPrimitive && el.asJsonPrimitive.isNumber -> {
                    val num = runCatching { el.asInt }.getOrNull()
                    if (num != null && num in 1..65535) port = num
                }
                el.isJsonArray -> {
                    val items = el.asJsonArray
                        .filter { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                        .map { it.asString.trim() }
                        .filter { it.isNotEmpty() }
                    if (items.isNotEmpty()) {
                        when {
                            items.all { cidrRegex.matches(it) } -> ips = items
                            items.all { packageRegex.matches(it) && !it.contains('/') } -> apps = items
                        }
                    }
                }
            }
        }
        return ProxyConfig(
            webvpnBaseUrl = webvpnBase,
            casLoginUrl = casUrl,
            userAgent = ua,
            proxyMode = mode,
            allowedApps = apps,
            allowedIps = ips,
            allowedDomains = defaults.allowedDomains,
            localProxyPort = port
        )
    }

    fun getConfig(): ProxyConfig {
        val json = sharedPreferences.getString("proxy_config", null) ?: return ProxyConfig()
        val obj = runCatching { JsonParser.parseString(json).asJsonObject }.getOrNull()
        if (obj != null && !obj.has("allowedApps") && !obj.has("webvpnBaseUrl")) {
            val recovered = recoverLegacyObfuscatedConfig(obj)
            saveConfig(recovered)
            return recovered
        }
        val parsed = runCatching { gson.fromJson(json, ProxyConfig::class.java) }.getOrNull()
        return sanitizeConfig(parsed)
    }

    fun clear() {
        sharedPreferences.edit { clear() }
    }
}
