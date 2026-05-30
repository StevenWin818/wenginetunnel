package io.github.stevenwin818.wenginetunnel

import android.os.Parcelable
import kotlinx.parcelize.Parcelize

@Parcelize
data class ProxyConfig(
    val webvpnBaseUrl: String = "https://v.guet.edu.cn",
    val casLoginUrl: String = "https://v.guet.edu.cn/https/77726476706e69737468656265737421f3f652d220256d44300d8db9d6562d/authserver/login",
    val userAgent: String = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0",
    
    // 代理模式
    val proxyMode: ProxyMode = ProxyMode.BY_APP,
    
    // 选中的应用程序包名列表
    val allowedApps: List<String> = emptyList(),
    
    // 需要代理的 IP 地址段 (CIDR 格式，例如 202.193.0.0/16)
    val allowedIps: List<String> = listOf("202.193.0.0/16", "172.16.0.0/12", "10.0.0.0/8"),
    
    // 需要代理的域名列表 (暂时在 Go 层处理)
    val allowedDomains: List<String> = emptyList(),
    
    val localProxyPort: Int = 9999
) : Parcelable

enum class ProxyMode {
    ALL,        // 全局代理 (通常配合特定的路由)
    BY_APP,     // 仅代理选中的应用
    BY_IP       // 仅代理指定 IP 段 (Android 路由层实现)
}
