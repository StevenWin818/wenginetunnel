package io.github.stevenwin818.wenginetunnel.ui.components

import android.content.res.Configuration
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import io.github.stevenwin818.wenginetunnel.VpnStateManager
import io.github.stevenwin818.wenginetunnel.ui.theme.WrdTunTheme
import kotlin.math.sqrt

@Composable
fun WrdTunEmblem(
    vpnState: VpnStateManager.VpnState,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme

    val targetArcColor = when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> colorScheme.outline
        VpnStateManager.VpnState.CONNECTING -> colorScheme.tertiary
        VpnStateManager.VpnState.CONNECTED -> colorScheme.onSurfaceVariant
    }
    val targetUpperColor = when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> colorScheme.onSurfaceVariant
        VpnStateManager.VpnState.CONNECTING -> colorScheme.primary
        VpnStateManager.VpnState.CONNECTED -> colorScheme.primary
    }
    val targetLowerColor = when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
        VpnStateManager.VpnState.CONNECTING -> colorScheme.tertiary
        VpnStateManager.VpnState.CONNECTED -> colorScheme.tertiary
    }
    val targetHaloColor = when (vpnState) {
        VpnStateManager.VpnState.DISCONNECTED -> colorScheme.surfaceContainerHigh.copy(alpha = 0.65f)
        VpnStateManager.VpnState.CONNECTING -> colorScheme.primaryContainer.copy(alpha = 0.55f)
        VpnStateManager.VpnState.CONNECTED -> colorScheme.primaryContainer.copy(alpha = 0.72f)
    }

    val arcColor by animateColorAsState(
        targetValue = targetArcColor,
        animationSpec = tween(durationMillis = 360),
        label = "emblemArcColor"
    )
    val upperColor by animateColorAsState(
        targetValue = targetUpperColor,
        animationSpec = tween(durationMillis = 360),
        label = "emblemUpperColor"
    )
    val lowerColor by animateColorAsState(
        targetValue = targetLowerColor,
        animationSpec = tween(durationMillis = 360),
        label = "emblemLowerColor"
    )
    val haloColor by animateColorAsState(
        targetValue = targetHaloColor,
        animationSpec = tween(durationMillis = 360),
        label = "emblemHaloColor"
    )

    val isConnecting = vpnState == VpnStateManager.VpnState.CONNECTING
    val pulse = if (isConnecting) {
        val infiniteTransition = rememberInfiniteTransition(label = "emblemPulse")
        val animatedPulse by infiniteTransition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulseProgress"
        )
        animatedPulse
    } else {
        0f
    }

    val breathingAlpha = if (isConnecting) {
        0.48f + 0.52f * pulse
    } else {
        1f
    }
    val lowerBreathingAlpha = if (isConnecting) {
        1f - 0.35f * pulse
    } else {
        1f
    }
    val haloScale = if (isConnecting) {
        0.92f + 0.08f * pulse
    } else {
        1f
    }

    Box(
        modifier = modifier.drawWithCache {
            val side = size.minDimension
            val offsetX = (size.width - side) / 2f
            val offsetY = (size.height - side) / 2f
            val s = side / 108f

            // Exact geometry from 108x108 launcher vector:
            // Left arc: M 39 30 A 28 28 0 0 0 39 78
            // Right arc: M 69 30 A 28 28 0 0 1 69 78
            val r = 28f * s
            val dx = sqrt(28f * 28f - 24f * 24f) // 14.422205
            val leftCx = offsetX + (39f + dx) * s
            val rightCx = offsetX + (69f - dx) * s
            val cy = offsetY + 54f * s
            val arcSize = Size(r * 2f, r * 2f)
            val leftTopLeft = Offset(leftCx - r, cy - r)
            val rightTopLeft = Offset(rightCx - r, cy - r)
            val arcStroke = Stroke(width = 6.5f * s, cap = StrokeCap.Round)
            val center = Offset(size.width / 2f, size.height / 2f)
            val baseHaloRadius = side * 0.46f

            // Upper capsule segment:
            // M 46.5 42.5 A 7.5 7.5 0 0 1 61.5 42.5 L 61.5 52.9 L 46.5 52.9 Z
            val capsuleLeft = offsetX + 46.5f * s
            val capsuleRight = offsetX + 61.5f * s
            val capsuleRadius = 7.5f * s
            val upperArcCenterY = offsetY + 42.5f * s
            val upperBottom = offsetY + 52.9f * s

            val upperPath = Path().apply {
                moveTo(capsuleLeft, upperArcCenterY)
                arcTo(
                    rect = Rect(
                        left = capsuleLeft,
                        top = upperArcCenterY - capsuleRadius,
                        right = capsuleRight,
                        bottom = upperArcCenterY + capsuleRadius
                    ),
                    startAngleDegrees = 180f,
                    sweepAngleDegrees = 180f,
                    forceMoveTo = false
                )
                lineTo(capsuleRight, upperBottom)
                lineTo(capsuleLeft, upperBottom)
                close()
            }

            // Lower capsule segment:
            // M 46.5 55.1 L 61.5 55.1 L 61.5 65.5 A 7.5 7.5 0 0 1 46.5 65.5 Z
            val lowerTop = offsetY + 55.1f * s
            val lowerArcCenterY = offsetY + 65.5f * s

            val lowerPath = Path().apply {
                moveTo(capsuleLeft, lowerTop)
                lineTo(capsuleRight, lowerTop)
                lineTo(capsuleRight, lowerArcCenterY)
                arcTo(
                    rect = Rect(
                        left = capsuleLeft,
                        top = lowerArcCenterY - capsuleRadius,
                        right = capsuleRight,
                        bottom = lowerArcCenterY + capsuleRadius
                    ),
                    startAngleDegrees = 0f,
                    sweepAngleDegrees = 180f,
                    forceMoveTo = false
                )
                close()
            }

            onDrawBehind {
                drawCircle(
                    color = haloColor,
                    radius = baseHaloRadius * haloScale,
                    center = center
                )

                drawArc(
                    color = arcColor.copy(alpha = arcColor.alpha * breathingAlpha),
                    startAngle = 121.0f,
                    sweepAngle = 118.0f,
                    useCenter = false,
                    topLeft = leftTopLeft,
                    size = arcSize,
                    style = arcStroke
                )

                drawArc(
                    color = arcColor.copy(alpha = arcColor.alpha * breathingAlpha),
                    startAngle = -59.0f,
                    sweepAngle = 118.0f,
                    useCenter = false,
                    topLeft = rightTopLeft,
                    size = arcSize,
                    style = arcStroke
                )

                drawPath(
                    path = upperPath,
                    color = upperColor.copy(alpha = upperColor.alpha * breathingAlpha)
                )

                drawPath(
                    path = lowerPath,
                    color = lowerColor.copy(alpha = lowerColor.alpha * lowerBreathingAlpha)
                )
            }
        }
    )
}

@Preview(name = "Emblem Light", showBackground = true)
@Preview(name = "Emblem Dark", showBackground = true, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun WrdTunEmblemPreview() {
    WrdTunTheme {
        Surface {
            Row(
                modifier = Modifier.padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                WrdTunEmblem(
                    vpnState = VpnStateManager.VpnState.DISCONNECTED,
                    modifier = Modifier.size(88.dp)
                )
                WrdTunEmblem(
                    vpnState = VpnStateManager.VpnState.CONNECTING,
                    modifier = Modifier.size(88.dp)
                )
                WrdTunEmblem(
                    vpnState = VpnStateManager.VpnState.CONNECTED,
                    modifier = Modifier.size(88.dp)
                )
            }
        }
    }
}
