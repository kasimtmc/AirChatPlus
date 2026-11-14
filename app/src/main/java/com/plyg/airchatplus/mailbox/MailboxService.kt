package com.plyg.airchatplus.mailbox

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.plyg.airchatplus.MainActivity
import com.plyg.airchatplus.R

/**
 * Keeps the app, and so its mailbox connection, alive in the background while unlocked and signed
 * in (requirement N-1). Its notification says nothing about anyone (N-2).
 */
class MailboxService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        channels(this)
        ServiceCompat.startForeground(
            this,
            ONGOING_ID,
            notification(this, CHANNEL_CONNECTION, getString(R.string.connected_notification)),
            // The type exists from Android 14; before, the service needs none.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
            } else {
                0
            },
        )
        return START_NOT_STICKY
    }

    companion object {
        private const val CHANNEL_CONNECTION = "connection"
        const val CHANNEL_MESSAGES = "messages"
        private const val ONGOING_ID = 1
        const val MESSAGE_ID = 2

        fun start(context: Context) {
            ContextCompat.startForegroundService(context, Intent(context, MailboxService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, MailboxService::class.java))
        }

        fun channels(context: Context) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_CONNECTION, context.getString(R.string.channel_connection), NotificationManager.IMPORTANCE_MIN)
            )
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_MESSAGES, context.getString(R.string.channel_messages), NotificationManager.IMPORTANCE_HIGH)
            )
        }

        fun notification(context: Context, channel: String, text: String): Notification {
            val open = PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
            return Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText(text)
                .setContentIntent(open)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .build()
        }
    }
}
