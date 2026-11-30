package io.github.stevenwin818.wenginetunnel.ui.components

import android.content.res.Configuration
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import io.github.stevenwin818.wenginetunnel.ProxyConfig
import io.github.stevenwin818.wenginetunnel.R
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme
import java.net.URI

internal fun normalizeGatewayUrl(raw: String): String {
    val trimmed = raw.trim()
    return when {
        trimmed.startsWith("https://", ignoreCase = true) ->
            "https://" + trimmed.substring(8).trimEnd('/')
        trimmed.startsWith("http://", ignoreCase = true) ->
            "http://" + trimmed.substring(7).trimEnd('/')
        else -> trimmed.trimEnd('/')
    }
}

internal fun validateGatewayUrl(raw: String): String? {
    val normalized = normalizeGatewayUrl(raw)
    if (normalized.isEmpty()) {
        return "请输入 WebVPN 网关地址"
    }
    if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
        return "网关地址需以 http:// 或 https:// 开头"
    }
    if (normalized.any { it.isWhitespace() }) {
        return "网关地址不能包含空格"
    }
    if (normalized.substringAfter("://").isEmpty()) {
        return "请输入有效的网关主机名"
    }
    val uri = runCatching { URI(normalized) }.getOrNull()
        ?: return "请输入有效的网关地址"
    val host = uri.host
    if (host.isNullOrBlank()) {
        return "请输入有效的网关主机名"
    }
    if (uri.port != -1 && uri.port !in 1..65535) {
        return "请输入有效的端口号 (1-65535)"
    }
    return null
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GatewaySettingsSheet(
    currentUrl: String,
    isEditable: Boolean,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        GatewaySettingsSheetContent(
            currentUrl = currentUrl,
            isEditable = isEditable,
            onSave = onSave
        )
    }
}

@Composable
private fun GatewaySettingsSheetContent(
    currentUrl: String,
    isEditable: Boolean,
    onSave: (String) -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme
    val defaultUrl = remember { ProxyConfig().webvpnBaseUrl }
    val urlState = rememberTextFieldState(currentUrl)
    LaunchedEffect(currentUrl) {
        if (urlState.text.toString() != currentUrl) {
            urlState.setTextAndPlaceCursorAtEnd(currentUrl)
        }
    }
    val urlInput = urlState.text.toString()

    val validationError = remember(urlInput) { validateGatewayUrl(urlInput) }
    val normalizedInput = remember(urlInput) { normalizeGatewayUrl(urlInput) }
    val canSave = isEditable && validationError == null
    val canReset = isEditable && normalizedInput != defaultUrl

    val triggerSave = {
        if (canSave) {
            onSave(normalizedInput)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(start = 20.dp, end = 20.dp, bottom = 20.dp)
    ) {
        Text(
            text = "网关设置",
            style = MaterialTheme.typography.titleLarge,
            color = colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "配置校园网 WebVPN 入口地址（默认 $defaultUrl）",
            style = MaterialTheme.typography.bodySmall,
            color = colorScheme.onSurfaceVariant
        )

        if (!isEditable) {
            Spacer(modifier = Modifier.height(12.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = colorScheme.secondaryContainer
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_ui_lock),
                        contentDescription = null,
                        tint = colorScheme.onSecondaryContainer,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "当前正在连接或已连接，断开连接后可修改网关地址。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colorScheme.onSecondaryContainer
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        OutlinedTextField(
            state = urlState,
            enabled = isEditable,
            lineLimits = TextFieldLineLimits.SingleLine,
            label = { Text("WebVPN 网关地址") },
            placeholder = { Text(defaultUrl) },
            leadingIcon = {
                Icon(
                    painter = painterResource(R.drawable.ic_ui_link),
                    contentDescription = null,
                    modifier = Modifier.size(20.dp)
                )
            },
            isError = validationError != null,
            supportingText = if (validationError != null) {
                { Text(validationError) }
            } else {
                null
            },
            shape = RoundedCornerShape(14.dp),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Done
            ),
            onKeyboardAction = { triggerSave() },
            modifier = Modifier.fillMaxWidth()
        )

        Spacer(modifier = Modifier.height(16.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(
                onClick = { urlState.setTextAndPlaceCursorAtEnd(defaultUrl) },
                enabled = canReset
            ) {
                Text("恢复默认")
            }

            Button(
                onClick = triggerSave,
                enabled = canSave,
                shape = CircleShape
            ) {
                Text("保存")
            }
        }
    }
}

@Preview(name = "Gateway Settings Light", showBackground = true)
@Preview(name = "Gateway Settings Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun GatewaySettingsPreview() {
    WrdTunTheme {
        Surface {
            GatewaySettingsSheetContent(
                currentUrl = ProxyConfig().webvpnBaseUrl,
                isEditable = true,
                onSave = {}
            )
        }
    }
}
