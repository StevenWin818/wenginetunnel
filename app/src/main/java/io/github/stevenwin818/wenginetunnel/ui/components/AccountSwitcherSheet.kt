package io.github.stevenwin818.wenginetunnel.ui.components

import android.content.res.Configuration
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import io.github.stevenwin818.wenginetunnel.R
import io.github.stevenwin818.wenginetunnel.SavedAccount
import io.github.stevenwin818.wenginetunnel.ui.theme.TabularDigitsStyle
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

internal fun formatAccountLastUsed(lastUsedAt: Long): String {
    if (lastUsedAt <= 0L) return "已保存"
    val formatter = SimpleDateFormat("MM-dd HH:mm", Locale.getDefault())
    return "最近使用 ${formatter.format(Date(lastUsedAt))}"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountSwitcherSheet(
    accounts: List<SavedAccount>,
    currentUsername: String,
    onDismiss: () -> Unit,
    onSelectAccount: (SavedAccount) -> Unit,
    onDeleteAccount: (SavedAccount) -> Unit,
    onUseNewAccount: () -> Unit,
    onClearAll: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var showClearConfirm by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        AccountSwitcherSheetContent(
            accounts = accounts,
            currentUsername = currentUsername,
            onSelectAccount = onSelectAccount,
            onDeleteAccount = onDeleteAccount,
            onUseNewAccount = onUseNewAccount,
            onRequestClearAll = { showClearConfirm = true }
        )
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            icon = {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_delete),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text("清空全部账号") },
            text = {
                Text("将删除本地保存的所有账号凭据与隔离会话缓存，此操作不可撤销。")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showClearConfirm = false
                        onClearAll()
                    },
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Text("确认清空")
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text("取消")
                }
            }
        )
    }
}

@Composable
private fun AccountSwitcherSheetContent(
    accounts: List<SavedAccount>,
    currentUsername: String,
    onSelectAccount: (SavedAccount) -> Unit,
    onDeleteAccount: (SavedAccount) -> Unit,
    onUseNewAccount: () -> Unit,
    onRequestClearAll: () -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 20.dp, bottom = 20.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "账号管理与切换",
                style = MaterialTheme.typography.titleLarge,
                color = colorScheme.onSurface
            )
            if (accounts.isNotEmpty()) {
                Surface(
                    shape = CircleShape,
                    color = colorScheme.secondaryContainer
                ) {
                    Text(
                        text = "${accounts.size} 个",
                        style = MaterialTheme.typography.labelMedium.merge(TabularDigitsStyle),
                        color = colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        if (accounts.isEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_person),
                        contentDescription = null,
                        tint = colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(28.dp)
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "暂无已保存账号",
                        style = MaterialTheme.typography.titleSmall,
                        color = colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "登录成功后会自动加密保存凭据，并按账号隔离会话 Cookie。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .heightIn(max = 320.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(accounts, key = { it.username }) { account ->
                    val isSelected = account.username == currentUsername.trim()
                    val lastUsedText = remember(account.lastUsedAt) {
                        formatAccountLastUsed(account.lastUsedAt)
                    }
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .clickable { onSelectAccount(account) },
                        shape = RoundedCornerShape(16.dp),
                        color = if (isSelected) {
                            colorScheme.primaryContainer.copy(alpha = 0.7f)
                        } else {
                            colorScheme.surfaceContainer
                        }
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 12.dp, top = 10.dp, bottom = 10.dp, end = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Surface(
                                shape = CircleShape,
                                color = if (isSelected) {
                                    colorScheme.primary
                                } else {
                                    colorScheme.surfaceContainerHighest
                                },
                                modifier = Modifier.size(38.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        painter = painterResource(
                                            if (isSelected) R.drawable.ic_ui_check else R.drawable.ic_ui_person
                                        ),
                                        contentDescription = null,
                                        tint = if (isSelected) {
                                            colorScheme.onPrimary
                                        } else {
                                            colorScheme.onSurfaceVariant
                                        },
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }

                            Spacer(modifier = Modifier.width(12.dp))

                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = account.username,
                                        style = MaterialTheme.typography.bodyLarge.copy(
                                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium
                                        ),
                                        color = if (isSelected) {
                                            colorScheme.onPrimaryContainer
                                        } else {
                                            colorScheme.onSurface
                                        },
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false)
                                    )
                                    if (isSelected) {
                                        Surface(
                                            shape = CircleShape,
                                            color = colorScheme.primary.copy(alpha = 0.14f)
                                        ) {
                                            Text(
                                                text = "当前",
                                                style = MaterialTheme.typography.labelMedium,
                                                color = colorScheme.primary,
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 1.dp)
                                            )
                                        }
                                    }
                                }
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = lastUsedText,
                                    style = MaterialTheme.typography.bodySmall.merge(TabularDigitsStyle),
                                    color = if (isSelected) {
                                        colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                                    } else {
                                        colorScheme.onSurfaceVariant
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }

                            IconButton(onClick = { onDeleteAccount(account) }) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_ui_delete),
                                    contentDescription = "删除账号 ${account.username}",
                                    tint = colorScheme.error,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
        HorizontalDivider(color = colorScheme.outlineVariant.copy(alpha = 0.5f))
        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilledTonalButton(
                onClick = onUseNewAccount,
                shape = CircleShape
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_person_add),
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("使用其他账号")
            }

            if (accounts.isNotEmpty()) {
                TextButton(
                    onClick = onRequestClearAll,
                    colors = ButtonDefaults.textButtonColors(contentColor = colorScheme.error)
                ) {
                    Text("清空全部")
                }
            }
        }
    }
}

@Preview(name = "Account Switcher Light", showBackground = true)
@Preview(name = "Account Switcher Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun AccountSwitcherPreview() {
    WrdTunTheme {
        Surface {
            AccountSwitcherSheetContent(
                accounts = listOf(
                    SavedAccount("2023001001", "secret1", 1_730_000_000_000L),
                    SavedAccount("2023001002", "secret2", 1_729_900_000_000L)
                ),
                currentUsername = "2023001001",
                onSelectAccount = {},
                onDeleteAccount = {},
                onUseNewAccount = {},
                onRequestClearAll = {}
            )
        }
    }
}
