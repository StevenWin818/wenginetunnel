package io.github.stevenwin818.wenginetunnel.ui.screens

import android.content.res.Configuration
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toDrawable
import io.github.stevenwin818.wenginetunnel.AppInfo
import io.github.stevenwin818.wenginetunnel.R
import io.github.stevenwin818.wenginetunnel.ui.components.AppIconImage
import io.github.stevenwin818.wenginetunnel.ui.theme.TabularDigitsStyle
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme

fun filterAndSortApps(
    apps: List<AppInfo>,
    query: String,
    showSelectedOnly: Boolean,
    hideSystemApps: Boolean,
    currentSelected: Set<String>,
    pinnedSelected: Set<String>,
    excludePackageName: String? = null
): List<AppInfo> {
    val trimmedQuery = query.trim()
    val filtered = apps.filter { app ->
        if (excludePackageName != null && app.packageName == excludePackageName) return@filter false
        val matchSearch = trimmedQuery.isEmpty() ||
            app.name.contains(trimmedQuery, ignoreCase = true) ||
            app.packageName.contains(trimmedQuery, ignoreCase = true)
        val matchSelected = !showSelectedOnly || app.packageName in currentSelected
        val matchSystem = !hideSystemApps || !app.isSystemApp
        matchSearch && matchSelected && matchSystem
    }
    val (pinned, others) = filtered.partition { it.packageName in pinnedSelected }
    return pinned + others
}

fun toggleAppSelection(
    currentAllowed: List<String>,
    packageName: String,
    checked: Boolean,
    excludePackageName: String? = null
): List<String> {
    val sanitized = currentAllowed
        .asSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && it != excludePackageName }
    val target = packageName.trim()
    return if (checked) {
        if (target.isEmpty() || target == excludePackageName) {
            sanitized.distinct().toList()
        } else {
            (sanitized + target).distinct().toList()
        }
    } else {
        sanitized.filterNot { it == target }.distinct().toList()
    }
}

fun selectAllVisibleApps(
    currentAllowed: List<String>,
    visiblePackages: List<String>,
    excludePackageName: String? = null
): List<String> {
    val base = currentAllowed.filter { it.isNotBlank() && it != excludePackageName }
    val additions = visiblePackages.filter { it.isNotBlank() && it != excludePackageName }
    return (base + additions).distinct()
}

fun invertVisibleApps(
    currentAllowed: List<String>,
    visiblePackages: List<String>,
    excludePackageName: String? = null
): List<String> {
    val result = currentAllowed
        .filter { it.isNotBlank() && it != excludePackageName }
        .toMutableSet()
    val visibleSet = visiblePackages
        .filter { it.isNotBlank() && it != excludePackageName }
        .toSet()
    for (pkg in visibleSet) {
        if (pkg in result) {
            result.remove(pkg)
        } else {
            result.add(pkg)
        }
    }
    return result.toList()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppSelectionScreen(
    appList: List<AppInfo>,
    isLoading: Boolean,
    allowedApps: List<String>,
    selfPackageName: String? = null,
    onUpdateAllowedApps: (List<String>) -> Unit,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)

    val searchState = rememberTextFieldState()
    val searchQuery = searchState.text.toString()
    var showSelectedOnly by remember { mutableStateOf(false) }
    var hideSystemApps by remember { mutableStateOf(false) }
    var showOverflowMenu by remember { mutableStateOf(false) }

    // 进入页面时锁定初始已选集合用于置顶，避免勾选时列表行发生跳动
    val initialSelected = remember { allowedApps.toSet() }
    val currentSelectedSet = remember(allowedApps, selfPackageName) {
        allowedApps.asSequence()
            .filter { it.isNotBlank() && it != selfPackageName }
            .toSet()
    }

    val displayApps = remember(
        appList,
        searchQuery,
        showSelectedOnly,
        hideSystemApps,
        currentSelectedSet,
        initialSelected,
        selfPackageName
    ) {
        filterAndSortApps(
            apps = appList,
            query = searchQuery,
            showSelectedOnly = showSelectedOnly,
            hideSystemApps = hideSystemApps,
            currentSelected = currentSelectedSet,
            pinnedSelected = initialSelected,
            excludePackageName = selfPackageName
        )
    }

    Scaffold(
        contentWindowInsets = WindowInsets.systemBars.union(WindowInsets.displayCutout),
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            painter = painterResource(R.drawable.ic_ui_arrow_back),
                            contentDescription = "返回"
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = "选择代理应用",
                            style = MaterialTheme.typography.titleLarge
                        )
                        Text(
                            text = "已选 ${currentSelectedSet.size} 个",
                            style = MaterialTheme.typography.labelMedium.merge(TabularDigitsStyle),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    Box {
                        IconButton(onClick = { showOverflowMenu = true }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_ui_more_vert),
                                contentDescription = "批量操作"
                            )
                        }
                        DropdownMenu(
                            expanded = showOverflowMenu,
                            onDismissRequest = { showOverflowMenu = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("全选当前列表") },
                                enabled = displayApps.isNotEmpty(),
                                onClick = {
                                    showOverflowMenu = false
                                    onUpdateAllowedApps(
                                        selectAllVisibleApps(
                                            currentAllowed = allowedApps,
                                            visiblePackages = displayApps.map { it.packageName },
                                            excludePackageName = selfPackageName
                                        )
                                    )
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("全不选") },
                                enabled = currentSelectedSet.isNotEmpty(),
                                onClick = {
                                    showOverflowMenu = false
                                    onUpdateAllowedApps(emptyList())
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("反选当前列表") },
                                enabled = displayApps.isNotEmpty(),
                                onClick = {
                                    showOverflowMenu = false
                                    onUpdateAllowedApps(
                                        invertVisibleApps(
                                            currentAllowed = allowedApps,
                                            visiblePackages = displayApps.map { it.packageName },
                                            excludePackageName = selfPackageName
                                        )
                                    )
                                }
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.surface
    ) { innerPadding ->
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
        ) {
            val useTwoPane = shouldUseTwoPaneLayout(maxWidth.value, maxHeight.value)

            Column(modifier = Modifier.fillMaxSize()) {
                if (useTwoPane) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        AppSearchField(
                            searchState = searchState,
                            modifier = Modifier.weight(1f)
                        )
                        AppFilterChips(
                            showSelectedOnly = showSelectedOnly,
                            onToggleSelectedOnly = { showSelectedOnly = !showSelectedOnly },
                            hideSystemApps = hideSystemApps,
                            onToggleHideSystem = { hideSystemApps = !hideSystemApps }
                        )
                    }
                } else {
                    AppSearchField(
                        searchState = searchState,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 4.dp)
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        AppFilterChips(
                            showSelectedOnly = showSelectedOnly,
                            onToggleSelectedOnly = { showSelectedOnly = !showSelectedOnly },
                            hideSystemApps = hideSystemApps,
                            onToggleHideSystem = { hideSystemApps = !hideSystemApps }
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))

                when {
                    isLoading && appList.isEmpty() -> {
                        Box(
                            modifier = Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                    displayApps.isEmpty() -> {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = if (showSelectedOnly && currentSelectedSet.isEmpty()) {
                                        "尚未选择任何代理应用"
                                    } else {
                                        "未找到匹配的应用"
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (searchQuery.isNotBlank() || showSelectedOnly || hideSystemApps) {
                                    Spacer(modifier = Modifier.height(8.dp))
                                    TextButton(
                                        onClick = {
                                            searchState.clearText()
                                            showSelectedOnly = false
                                            hideSystemApps = false
                                        }
                                    ) {
                                        Text("重置筛选")
                                    }
                                }
                            }
                        }
                    }
                    useTwoPane -> {
                        LazyVerticalGrid(
                            columns = GridCells.Fixed(2),
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            items(displayApps, key = { it.packageName }) { app ->
                                val isChecked = app.packageName in currentSelectedSet
                                AppSelectionRow(
                                    app = app,
                                    isChecked = isChecked,
                                    onCheckedChange = { checked ->
                                        onUpdateAllowedApps(
                                            toggleAppSelection(
                                                currentAllowed = allowedApps,
                                                packageName = app.packageName,
                                                checked = checked,
                                                excludePackageName = selfPackageName
                                            )
                                        )
                                    },
                                    modifier = Modifier.clip(RoundedCornerShape(14.dp))
                                )
                            }
                        }
                    }
                    else -> {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(vertical = 6.dp)
                        ) {
                            items(displayApps, key = { it.packageName }) { app ->
                                val isChecked = app.packageName in currentSelectedSet
                                AppSelectionRow(
                                    app = app,
                                    isChecked = isChecked,
                                    onCheckedChange = { checked ->
                                        onUpdateAllowedApps(
                                            toggleAppSelection(
                                                currentAllowed = allowedApps,
                                                packageName = app.packageName,
                                                checked = checked,
                                                excludePackageName = selfPackageName
                                            )
                                        )
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppSearchField(
    searchState: TextFieldState,
    modifier: Modifier = Modifier
) {
    OutlinedTextField(
        state = searchState,
        placeholder = { Text("搜索应用名或包名") },
        leadingIcon = {
            Icon(
                painter = painterResource(R.drawable.ic_ui_search),
                contentDescription = null,
                modifier = Modifier.size(20.dp)
            )
        },
        trailingIcon = {
            if (searchState.text.isNotEmpty()) {
                IconButton(onClick = { searchState.clearText() }) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_close),
                        contentDescription = "清除搜索",
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        },
        lineLimits = TextFieldLineLimits.SingleLine,
        shape = RoundedCornerShape(28.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            focusedBorderColor = MaterialTheme.colorScheme.primary,
            unfocusedBorderColor = MaterialTheme.colorScheme.surfaceContainerHigh
        ),
        modifier = modifier
    )
}

@Composable
private fun AppFilterChips(
    showSelectedOnly: Boolean,
    onToggleSelectedOnly: () -> Unit,
    hideSystemApps: Boolean,
    onToggleHideSystem: () -> Unit
) {
    FilterChip(
        selected = showSelectedOnly,
        onClick = onToggleSelectedOnly,
        leadingIcon = if (showSelectedOnly) {
            {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_check),
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
            }
        } else null,
        label = { Text("仅看已选") }
    )

    FilterChip(
        selected = hideSystemApps,
        onClick = onToggleHideSystem,
        leadingIcon = if (hideSystemApps) {
            {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_check),
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
            }
        } else null,
        label = { Text("隐藏系统应用") }
    )
}

@Composable
private fun AppSelectionRow(
    app: AppInfo,
    isChecked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .toggleable(
                value = isChecked,
                role = Role.Checkbox,
                onValueChange = onCheckedChange
            )
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        AppIconImage(
            packageName = app.packageName,
            drawable = app.icon,
            modifier = Modifier.size(40.dp)
        )
        Spacer(modifier = Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = app.name,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(1.dp))
            Text(
                text = app.packageName,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Checkbox(
            checked = isChecked,
            onCheckedChange = null
        )
    }
}

@Preview(name = "App Selection Light", showBackground = true)
@Preview(name = "App Selection Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun AppSelectionPreview() {
    val mockApps = listOf(
        AppInfo("Chrome", "com.android.chrome", 0xFF4285F4.toInt().toDrawable(), false),
        AppInfo("Campus Mail", "edu.example.mail", 0xFF047857.toInt().toDrawable(), false),
        AppInfo("System Settings", "com.android.settings", 0xFF71717A.toInt().toDrawable(), true)
    )
    WrdTunTheme {
        AppSelectionScreen(
            appList = mockApps,
            isLoading = false,
            allowedApps = listOf("edu.example.mail"),
            onUpdateAllowedApps = {},
            onBack = {}
        )
    }
}

@Preview(name = "App Selection Landscape", widthDp = 840, heightDp = 390, showBackground = true)
@Composable
private fun AppSelectionLandscapePreview() {
    val mockApps = listOf(
        AppInfo("Chrome", "com.android.chrome", 0xFF4285F4.toInt().toDrawable(), false),
        AppInfo("Campus Mail", "edu.example.mail", 0xFF047857.toInt().toDrawable(), false),
        AppInfo("Edge", "com.microsoft.emmx", 0xFF0078D4.toInt().toDrawable(), false),
        AppInfo("System Settings", "com.android.settings", 0xFF71717A.toInt().toDrawable(), true)
    )
    WrdTunTheme {
        AppSelectionScreen(
            appList = mockApps,
            isLoading = false,
            allowedApps = listOf("edu.example.mail"),
            onUpdateAllowedApps = {},
            onBack = {}
        )
    }
}
