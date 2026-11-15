package com.plyg.airchatplus.call

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.plyg.airchatplus.AirChatPlusApp

/** "Decline" on the incoming-call notification, without opening the app. */
class CallActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ACTION_DECLINE) (context.applicationContext as AirChatPlusApp).core.calls.hangUp()
    }

    companion object {
        const val ACTION_DECLINE = "com.plyg.airchatplus.action.DECLINE_CALL"
    }
}
