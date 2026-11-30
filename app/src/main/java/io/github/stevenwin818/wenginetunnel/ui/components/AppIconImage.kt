package io.github.stevenwin818.wenginetunnel.ui.components

import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import androidx.core.graphics.createBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private object AppIconCache {
    private const val ICON_SIZE_PX = 128
    private val cache = object : LruCache<String, ImageBitmap>(120) {}

    fun get(packageName: String): ImageBitmap? = cache.get(packageName)

    fun decodeAndCache(packageName: String, drawable: Drawable): ImageBitmap {
        cache.get(packageName)?.let { return it }
        val cloned = drawable.constantState?.newDrawable()?.mutate()
        val bitmap = createBitmap(ICON_SIZE_PX, ICON_SIZE_PX)
        val canvas = Canvas(bitmap)
        if (cloned != null) {
            cloned.setBounds(0, 0, ICON_SIZE_PX, ICON_SIZE_PX)
            cloned.draw(canvas)
        } else {
            synchronized(drawable) {
                drawable.setBounds(0, 0, ICON_SIZE_PX, ICON_SIZE_PX)
                drawable.draw(canvas)
            }
        }
        val imageBitmap = bitmap.asImageBitmap()
        cache.put(packageName, imageBitmap)
        return imageBitmap
    }
}

@Composable
fun AppIconImage(
    packageName: String,
    drawable: Drawable,
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(10.dp),
    contentDescription: String? = null
) {
    var imageBitmap by remember(packageName) { mutableStateOf(AppIconCache.get(packageName)) }

    LaunchedEffect(packageName, drawable) {
        val hit = AppIconCache.get(packageName)
        if (hit != null) {
            imageBitmap = hit
        } else {
            imageBitmap = withContext(Dispatchers.Default) {
                runCatching { AppIconCache.decodeAndCache(packageName, drawable) }.getOrNull()
            }
        }
    }

    val bitmap = imageBitmap
    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = contentDescription,
            contentScale = ContentScale.Fit,
            modifier = modifier.clip(shape)
        )
    } else {
        Box(
            modifier = modifier
                .clip(shape)
                .background(MaterialTheme.colorScheme.surfaceContainerHigh)
        )
    }
}
