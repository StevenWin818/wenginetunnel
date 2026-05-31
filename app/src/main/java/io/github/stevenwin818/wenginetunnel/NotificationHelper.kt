package io.github.stevenwin818.wenginetunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat

class NotificationHelper(private val context: Context) {
    companion object {
        const val CHANNEL_ID = "webvpn_service_channel"
        const val NOTIFICATION_ID = 1
    }

    init {
        createNotificationChannel()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "WebVPN Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Running WebVPN Proxy"
            }
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    fun createNotification(status: String, stopPendingIntent: android.app.PendingIntent? = null): Notification {
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setContentTitle("WRD-Pass")
            .setContentText(status)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true)
            .setOnlyAlertOnce(true)

        if (stopPendingIntent != null) {
            builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, "断开连接", stopPendingIntent)
        }

        return builder.build()
    }
}
