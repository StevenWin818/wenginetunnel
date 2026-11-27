package io.github.stevenwin818.wenginetunnel

import android.os.Parcelable
import com.google.gson.annotations.SerializedName
import kotlinx.parcelize.Parcelize

@Parcelize
data class ProxyConfig(
    @SerializedName("webvpnBaseUrl")
    val webvpnBaseUrl: String = "https://v.guet.edu.cn",
    @SerializedName("casLoginUrl")
    val casLoginUrl: String = "https://v.guet.edu.cn/https/77726476706e69737468656265737421f3f652d220256d44300d8db9d6562d/authserver/login",
    @SerializedName("userAgent")
    val userAgent: String = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0",
    
    // 代理模式
    @SerializedName("proxyMode")
    val proxyMode: ProxyMode = ProxyMode.BY_APP,
    
    // 选中的应用程序包名列表
    @SerializedName("allowedApps")
    val allowedApps: List<String> = emptyList(),
    
    // 需要代理的 IP 地址段 (CIDR 格式，例如 202.193.0.0/16)
    @SerializedName("allowedIps")
    val allowedIps: List<String> = listOf("202.193.0.0/16", "172.16.0.0/12", "10.0.0.0/8"),
    
    // 需要代理的域名列表 (暂时在 Go 层处理)
    @SerializedName("allowedDomains")
    val allowedDomains: List<String> = emptyList(),
    
    @SerializedName("localProxyPort")
    val localProxyPort: Int = 9999
) : Parcelable

enum class ProxyMode {
    @SerializedName("ALL")
    ALL,        // 全局代理 (通常配合特定的路由)
    @SerializedName("BY_APP")
    BY_APP,     // 仅代理选中的应用
    @SerializedName("BY_IP")
    BY_IP       // 仅代理指定 IP 段 (Android 路由层实现)
}
