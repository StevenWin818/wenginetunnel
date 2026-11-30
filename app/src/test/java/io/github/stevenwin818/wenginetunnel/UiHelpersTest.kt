package io.github.stevenwin818.wenginetunnel

import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.PixelFormat
import android.graphics.drawable.Drawable
import io.github.stevenwin818.wenginetunnel.ui.components.formatAccountLastUsed
import io.github.stevenwin818.wenginetunnel.ui.components.normalizeGatewayUrl
import io.github.stevenwin818.wenginetunnel.ui.components.validateGatewayUrl
import io.github.stevenwin818.wenginetunnel.ui.screens.accountCardSubtitle
import io.github.stevenwin818.wenginetunnel.ui.screens.effectiveSelectedAppCount
import io.github.stevenwin818.wenginetunnel.ui.screens.extractGatewayHost
import io.github.stevenwin818.wenginetunnel.ui.screens.filterAndSortApps
import io.github.stevenwin818.wenginetunnel.ui.screens.homeStatusSubtitle
import io.github.stevenwin818.wenginetunnel.ui.screens.invertVisibleApps
import io.github.stevenwin818.wenginetunnel.ui.screens.resolveLockedPasswordEdit
import io.github.stevenwin818.wenginetunnel.ui.screens.selectAllVisibleApps
import io.github.stevenwin818.wenginetunnel.ui.screens.shouldUseTwoPaneLayout
import io.github.stevenwin818.wenginetunnel.ui.screens.toggleAppSelection
import io.github.stevenwin818.wenginetunnel.ui.screens.validateProxyConfigForConnect
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiHelpersTest {

    private val dummyDrawable: Drawable = object : Drawable() {
        override fun draw(canvas: Canvas) = Unit
        override fun setAlpha(alpha: Int) = Unit
        override fun setColorFilter(colorFilter: ColorFilter?) = Unit
        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }

    private fun app(
        name: String,
        pkg: String,
        isSystem: Boolean = false
    ) = AppInfo(
        name = name,
        packageName = pkg,
        icon = dummyDrawable,
        isSystemApp = isSystem
    )

    @Test
    fun extractGatewayHostHandlesSchemesPortsPathsAndBlankInputs() {
        assertEquals("v.guet.edu.cn", extractGatewayHost("https://v.guet.edu.cn"))
        assertEquals("v.guet.edu.cn", extractGatewayHost("  https://v.guet.edu.cn/auth/login?a=1#top  "))
        assertEquals("10.0.0.1:8443", extractGatewayHost("http://10.0.0.1:8443/webvpn"))
        assertEquals("V.GUET.EDU.CN", extractGatewayHost("HTTPS://V.GUET.EDU.CN/"))
        assertEquals("v.guet.edu.cn", extractGatewayHost("user@v.guet.edu.cn/path"))
        assertEquals("v.guet.edu.cn", extractGatewayHost("v.guet.edu.cn"))
        assertEquals("[::1]:8443", extractGatewayHost("https://[::1]:8443/path"))
        assertEquals("", extractGatewayHost("https://:8443"))
        assertEquals("", extractGatewayHost(""))
        assertEquals("", extractGatewayHost("   "))
        assertEquals("", extractGatewayHost("https://"))
    }

    @Test
    fun gatewayValidationAndNormalizationHandleValidAndInvalidUrls() {
        assertEquals("https://v.guet.edu.cn", normalizeGatewayUrl("  HTTPS://v.guet.edu.cn///  "))
        assertEquals("http://10.0.0.1:8443", normalizeGatewayUrl("HTTP://10.0.0.1:8443/"))
        assertEquals("https://", normalizeGatewayUrl("https://"))
        assertEquals("https://", normalizeGatewayUrl("https:///"))
        assertEquals("", normalizeGatewayUrl("   "))

        assertNull(validateGatewayUrl("https://v.guet.edu.cn"))
        assertNull(validateGatewayUrl("HTTPS://v.guet.edu.cn/"))
        assertNull(validateGatewayUrl("http://10.0.0.1:8443"))
        assertNull(validateGatewayUrl("https://[::1]:8443"))

        assertEquals("请输入 WebVPN 网关地址", validateGatewayUrl(""))
        assertEquals("请输入 WebVPN 网关地址", validateGatewayUrl("   "))
        assertEquals("网关地址需以 http:// 或 https:// 开头", validateGatewayUrl("v.guet.edu.cn"))
        assertEquals("网关地址需以 http:// 或 https:// 开头", validateGatewayUrl("ftp://v.guet.edu.cn"))
        assertEquals("请输入有效的网关主机名", validateGatewayUrl("https://"))
        assertEquals("请输入有效的网关主机名", validateGatewayUrl("https:///path"))
        assertEquals("请输入有效的网关主机名", validateGatewayUrl("https://:8443"))
        assertEquals("请输入有效的网关主机名", validateGatewayUrl("https://v.guet.edu.cn:abc"))
        assertEquals("请输入有效的端口号 (1-65535)", validateGatewayUrl("https://v.guet.edu.cn:99999"))
        assertEquals("请输入有效的端口号 (1-65535)", validateGatewayUrl("https://v.guet.edu.cn:0"))
        assertEquals("网关地址不能包含空格", validateGatewayUrl("https://v.guet.edu.cn extra"))
    }

    @Test
    fun filterAndSortAppsPinsInitialSelectedAndFiltersProperly() {
        val alpha = app("Alpha", "com.alpha", isSystem = false)
        val beta = app("Beta", "com.beta", isSystem = true)
        val gamma = app("Gamma", "org.gamma", isSystem = false)
        val delta = app("Delta", "com.delta", isSystem = true)
        val apps = listOf(alpha, beta, gamma, delta)

        // Pinned items (gamma) stay at the top even if currentSelected adds alpha
        val pinnedResult = filterAndSortApps(
            apps = apps,
            query = "",
            showSelectedOnly = false,
            hideSystemApps = false,
            currentSelected = setOf("com.alpha", "org.gamma"),
            pinnedSelected = setOf("org.gamma")
        )
        assertEquals(listOf("org.gamma", "com.alpha", "com.beta", "com.delta"), pinnedResult.map { it.packageName })

        // Toggling off gamma in currentSelected does not unpin it while on the screen
        val unpinnedStableResult = filterAndSortApps(
            apps = apps,
            query = "",
            showSelectedOnly = false,
            hideSystemApps = false,
            currentSelected = emptySet(),
            pinnedSelected = setOf("org.gamma")
        )
        assertEquals(listOf("org.gamma", "com.alpha", "com.beta", "com.delta"), unpinnedStableResult.map { it.packageName })

        // showSelectedOnly filters by currentSelected (not pinnedSelected)
        val selectedOnlyResult = filterAndSortApps(
            apps = apps,
            query = "",
            showSelectedOnly = true,
            hideSystemApps = false,
            currentSelected = setOf("com.alpha"),
            pinnedSelected = setOf("org.gamma")
        )
        assertEquals(listOf("com.alpha"), selectedOnlyResult.map { it.packageName })

        // hideSystemApps excludes system apps
        val noSystemResult = filterAndSortApps(
            apps = apps,
            query = "",
            showSelectedOnly = false,
            hideSystemApps = true,
            currentSelected = emptySet(),
            pinnedSelected = emptySet()
        )
        assertEquals(listOf("com.alpha", "org.gamma"), noSystemResult.map { it.packageName })

        // Query matches case-insensitively on both app name and packageName
        val queryByName = filterAndSortApps(
            apps = apps,
            query = "  GAM ",
            showSelectedOnly = false,
            hideSystemApps = false,
            currentSelected = emptySet(),
            pinnedSelected = emptySet()
        )
        assertEquals(listOf("org.gamma"), queryByName.map { it.packageName })

        val queryByPkg = filterAndSortApps(
            apps = apps,
            query = "com.",
            showSelectedOnly = false,
            hideSystemApps = true,
            currentSelected = emptySet(),
            pinnedSelected = emptySet()
        )
        assertEquals(listOf("com.alpha"), queryByPkg.map { it.packageName })
    }

    @Test
    fun formatAccountLastUsedHandlesZeroAndPositiveTimestamps() {
        assertEquals("已保存", formatAccountLastUsed(0L))
        assertEquals("已保存", formatAccountLastUsed(-1L))
        val formatted = formatAccountLastUsed(1_730_000_000_000L)
        assertTrue(formatted.startsWith("最近使用 "))
    }

    @Test
    fun validateProxyConfigForConnectHandlesByIpEmptyByAppAndSelfExclusion() {
        val selfPkg = "io.github.stevenwin818.wenginetunnel"
        assertNotNull(validateProxyConfigForConnect(ProxyConfig(proxyMode = ProxyMode.BY_IP), selfPkg))
        assertNotNull(validateProxyConfigForConnect(ProxyConfig(proxyMode = ProxyMode.BY_APP, allowedApps = emptyList()), selfPkg))
        assertNotNull(validateProxyConfigForConnect(ProxyConfig(proxyMode = ProxyMode.BY_APP, allowedApps = listOf(selfPkg, " ")), selfPkg))
        assertNull(validateProxyConfigForConnect(ProxyConfig(proxyMode = ProxyMode.BY_APP, allowedApps = listOf("com.android.chrome")), selfPkg))
        assertNull(validateProxyConfigForConnect(ProxyConfig(proxyMode = ProxyMode.ALL, allowedApps = emptyList()), selfPkg))

        assertEquals(
            2,
            effectiveSelectedAppCount(
                allowedApps = listOf("com.android.chrome", "com.android.chrome", selfPkg, " ", "com.termux"),
                selfPackageName = selfPkg
            )
        )
    }

    @Test
    fun filterAndBatchHelpersExcludeSelfAndRespectVisibleScope() {
        val selfPkg = "io.github.stevenwin818.wenginetunnel"
        val apps = listOf(
            app("WRDTun", selfPkg, isSystem = false),
            app("Chrome", "com.android.chrome", isSystem = true),
            app("Edge", "com.microsoft.emmx", isSystem = false)
        )

        val filtered = filterAndSortApps(
            apps = apps,
            query = "",
            showSelectedOnly = false,
            hideSystemApps = false,
            currentSelected = setOf(selfPkg, "com.microsoft.emmx"),
            pinnedSelected = setOf(selfPkg, "com.microsoft.emmx"),
            excludePackageName = selfPkg
        )
        assertEquals(listOf("com.microsoft.emmx", "com.android.chrome"), filtered.map { it.packageName })

        assertEquals(
            listOf("hidden.app", "com.android.chrome", "com.microsoft.emmx"),
            selectAllVisibleApps(
                currentAllowed = listOf("hidden.app", "com.android.chrome"),
                visiblePackages = listOf("com.android.chrome", "com.microsoft.emmx", selfPkg),
                excludePackageName = selfPkg
            )
        )

        val inverted = invertVisibleApps(
            currentAllowed = listOf("hidden.app", "com.android.chrome"),
            visiblePackages = listOf("com.android.chrome", "com.microsoft.emmx", selfPkg),
            excludePackageName = selfPkg
        ).toSet()
        assertEquals(setOf("hidden.app", "com.microsoft.emmx"), inverted)
    }

    @Test
    fun toggleAppSelectionRemovesAllDuplicatesAndExcludesSelf() {
        val selfPkg = "io.github.stevenwin818.wenginetunnel"
        val dirtyList = listOf("com.android.chrome", "com.android.chrome", selfPkg, " ", "com.termux")

        assertEquals(
            listOf("com.termux"),
            toggleAppSelection(
                currentAllowed = dirtyList,
                packageName = "com.android.chrome",
                checked = false,
                excludePackageName = selfPkg
            )
        )

        assertEquals(
            listOf("com.android.chrome", "com.termux", "org.mozilla.firefox"),
            toggleAppSelection(
                currentAllowed = dirtyList,
                packageName = "org.mozilla.firefox",
                checked = true,
                excludePackageName = selfPkg
            )
        )

        assertEquals(
            listOf("com.android.chrome", "com.termux"),
            toggleAppSelection(
                currentAllowed = dirtyList,
                packageName = selfPkg,
                checked = true,
                excludePackageName = selfPkg
            )
        )
    }

    @Test
    fun accountCardAndHomeStatusSubtitlesReflectExactUiState() {
        assertEquals("已锁定", accountCardSubtitle(false, "u", "p"))
        assertEquals("填写账号密码", accountCardSubtitle(true, "", ""))
        assertEquals("填写账号密码", accountCardSubtitle(true, "u", ""))
        assertEquals("", accountCardSubtitle(true, "u", "p"))

        assertEquals(
            "请填写校园网账号以连接",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, "", "", ProxyMode.BY_APP, 0)
        )
        assertEquals(
            "请输入密码以连接 · 2023001",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, " 2023001 ", "", ProxyMode.BY_APP, 1)
        )
        assertEquals(
            "请先切换分流模式",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, "2023001", "pw", ProxyMode.BY_IP, 1)
        )
        assertEquals(
            "请先选择至少 1 个代理应用",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, "2023001", "pw", ProxyMode.BY_APP, 0)
        )
        assertEquals(
            "准备就绪 · 2023001",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, "2023001", "pw", ProxyMode.BY_APP, 2)
        )
        assertEquals(
            "准备就绪 · 2023001",
            homeStatusSubtitle(VpnStateManager.VpnState.DISCONNECTED, "", null, "2023001", "pw", ProxyMode.ALL, 0)
        )
        assertEquals(
            "正在建立加密隧道...",
            homeStatusSubtitle(VpnStateManager.VpnState.CONNECTING, "", null, "2023001", "pw", ProxyMode.ALL, 0)
        )
        assertEquals(
            "隧道运行中 · 2023001",
            homeStatusSubtitle(VpnStateManager.VpnState.CONNECTED, "", "2023001", "2023001", "pw", ProxyMode.ALL, 0)
        )
    }

    @Test
    fun resolveLockedPasswordEditStartsFreshOrAdoptsFullAutofill() {
        assertEquals("a", resolveLockedPasswordEdit("secret", "secreta", isFullReplacement = false))
        assertEquals("newPass", resolveLockedPasswordEdit("secret", "newPass", isFullReplacement = true))
        assertEquals("", resolveLockedPasswordEdit("secret", "secre", isFullReplacement = false))
        assertEquals("", resolveLockedPasswordEdit("secret", "xsecret", isFullReplacement = false))
    }

    @Test
    fun shouldUseTwoPaneLayoutMatchesLandscapeAndWideScreens() {
        assertFalse(shouldUseTwoPaneLayout(widthDp = 412f, heightDp = 915f))
        assertFalse(shouldUseTwoPaneLayout(widthDp = 480f, heightDp = 360f))
        assertTrue(shouldUseTwoPaneLayout(widthDp = 840f, heightDp = 390f))
        assertTrue(shouldUseTwoPaneLayout(widthDp = 560f, heightDp = 360f))
        assertTrue(shouldUseTwoPaneLayout(widthDp = 640f, heightDp = 720f))
    }
}
