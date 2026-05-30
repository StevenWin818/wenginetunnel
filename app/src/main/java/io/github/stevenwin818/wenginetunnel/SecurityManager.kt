package io.github.stevenwin818.wenginetunnel

import android.content.Context
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.gson.Gson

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

    fun saveCredentials(username: String, password: String) {
        sharedPreferences.edit {
            putString("username", username)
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

    fun saveCookie(cookie: String) {
        sharedPreferences.edit {
            putString("webvpn_cookie", cookie)
        }
    }

    fun getCookie(): String? = sharedPreferences.getString("webvpn_cookie", null)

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
