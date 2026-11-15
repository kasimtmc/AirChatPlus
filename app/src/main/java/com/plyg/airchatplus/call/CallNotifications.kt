package com.plyg.airchatplus.call

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.plyg.airchatplus.MainActivity
import com.plyg.airchatplus.R

/**
 * The notifications of calls: an incoming call that opens the app full screen, also over the lock
 * screen, and the one a call under way keeps while the app is away. Neither says who calls (N-2).
 */
object CallNotifications {
    private const val CHANNEL_CALLS = "calls"
    private const val CHANNEL_ONGOING = "call_ongoing"
    private const val ID_INCOMING = 3
    const val ID_ONGOING = 4
    private const val REQUEST_OPEN = 10
    private const val REQUEST_ANSWER = 11
    private const val REQUEST_DECLINE = 12

    fun channels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        // The app rings itself (Ringer), so the channel stays silent.
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_CALLS, context.getString(R.string.channel_calls), NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setSound(null, null)
                enableVibration(false)
            },
        )
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ONGOING, context.getString(R.string.channel_call_ongoing), NotificationManager.IMPORTANCE_LOW),
        )
    }

    /** A call comes in: full screen, with Answer and Decline. */
    fun incoming(context: Context) {
        channels(context)
        val open = open(context, REQUEST_OPEN, null)
        val answer = open(context, REQUEST_ANSWER, MainActivity.ACTION_ANSWER)
        val decline = PendingIntent.getBroadcast(
            context,
            REQUEST_DECLINE,
            Intent(context, CallActionReceiver::class.java).setAction(CallActionReceiver.ACTION_DECLINE),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(context, CHANNEL_CALLS)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.incoming_call))
            .setCategory(Notification.CATEGORY_CALL)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOngoing(true)
            .setContentIntent(open)
            .setFullScreenIntent(open, true)
            .addAction(Notification.Action.Builder(null, context.getString(R.string.decline), decline).build())
            .addAction(Notification.Action.Builder(null, context.getString(R.string.answer), answer).build())
            .build()
        runCatching { context.getSystemService(NotificationManager::class.java).notify(ID_INCOMING, notification) }
    }

    fun cancelIncoming(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(ID_INCOMING)
    }

    /** What the call service shows while a call goes on. */
    fun ongoing(context: Context): Notification {
        channels(context)
        return Notification.Builder(context, CHANNEL_ONGOING)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.call_ongoing))
            .setCategory(Notification.CATEGORY_CALL)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .setContentIntent(open(context, REQUEST_OPEN, null))
            .build()
    }

    private fun open(context: Context, request: Int, action: String?): PendingIntent = PendingIntent.getActivity(
        context,
        request,
        Intent(context, MainActivity::class.java)
            .setAction(action)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE,
    )
}
