package io.github.stevenwin818.wenginetunnel.ui.components

import android.content.res.Configuration
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import io.github.stevenwin818.wenginetunnel.R
import io.github.stevenwin818.wenginetunnel.ui.theme.TabularDigitsStyle
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun MfaDialog(
    onDismiss: () -> Unit,
    onSendSms: suspend () -> Boolean,
    onSubmit: (String, () -> Unit) -> Unit
) {
    val codeState = rememberTextFieldState()
    val code = codeState.text.toString()
    var countdown by remember { mutableIntStateOf(0) }
    var isSendingSms by remember { mutableStateOf(false) }
    var isSubmitting by remember { mutableStateOf(false) }
    val coroutineScope = rememberCoroutineScope()

    LaunchedEffect(countdown) {
        if (countdown > 0) {
            delay(1000L)
            countdown -= 1
        }
    }

    val triggerSubmit = {
        val trimmed = codeState.text.toString().trim()
        if (trimmed.isNotEmpty() && !isSubmitting) {
            isSubmitting = true
            onSubmit(trimmed) { isSubmitting = false }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isSubmitting) onDismiss() },
        properties = DialogProperties(
            dismissOnBackPress = !isSubmitting,
            dismissOnClickOutside = false
        ),
        icon = {
            Icon(
                painter = painterResource(R.drawable.ic_ui_shield),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(28.dp)
            )
        },
        title = {
            Text(
                text = "安全验证",
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
            ) {
                Text(
                    text = "当前账号需要短信验证码以完成二次认证。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        state = codeState,
                        enabled = !isSubmitting,
                        lineLimits = TextFieldLineLimits.SingleLine,
                        label = { Text("验证码") },
                        shape = RoundedCornerShape(14.dp),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Number,
                            imeAction = ImeAction.Done
                        ),
                        onKeyboardAction = { triggerSubmit() },
                        modifier = Modifier.weight(1f)
                    )
                    FilledTonalButton(
                        onClick = {
                            if (isSendingSms) return@FilledTonalButton
                            isSendingSms = true
                            coroutineScope.launch {
                                try {
                                    if (onSendSms()) {
                                        countdown = 120
                                    }
                                } finally {
                                    isSendingSms = false
                                }
                            }
                        },
                        enabled = countdown == 0 && !isSendingSms && !isSubmitting,
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 14.dp),
                        modifier = Modifier
                            .padding(top = 8.dp)
                            .widthIn(min = 84.dp)
                    ) {
                        when {
                            isSendingSms -> {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                            }
                            countdown > 0 -> {
                                Text(
                                    text = "${countdown}s",
                                    style = MaterialTheme.typography.labelLarge.merge(TabularDigitsStyle),
                                    maxLines = 1
                                )
                            }
                            else -> {
                                Text(
                                    text = "获取",
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = triggerSubmit,
                enabled = code.trim().isNotEmpty() && !isSubmitting,
                shape = CircleShape
            ) {
                if (isSubmitting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("验证中...")
                } else {
                    Text("验证")
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !isSubmitting
            ) {
                Text("取消")
            }
        }
    )
}

@Preview(name = "MFA Dialog Light", showBackground = true)
@Preview(name = "MFA Dialog Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun MfaDialogPreview() {
    WrdTunTheme {
        MfaDialog(
            onDismiss = {},
            onSendSms = { true },
            onSubmit = { _, done -> done() }
        )
    }
}
