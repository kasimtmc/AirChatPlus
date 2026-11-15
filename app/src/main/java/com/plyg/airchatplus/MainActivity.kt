package com.plyg.airchatplus

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.lifecycle.lifecycleScope
import com.plyg.airchatplus.ui.AppScreen
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    companion object {
        /** "Answer" on the incoming-call notification. */
        const val ACTION_ANSWER = "com.plyg.airchatplus.action.ANSWER_CALL"
    }

    override fun onStart() {
        super.onStart()
        (application as AirChatPlusApp).core.visible = true
    }

    override fun onStop() {
        super.onStop()
        (application as AirChatPlusApp).core.visible = false
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, and a blank preview in recent apps.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        // Android 13+: notifications need asking; they never carry names or content (N-2).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface { AppScreen() }
            }
        }
        handle(intent)
        // A call comes in or goes on: show over the phone's lock screen and wake it. The app's own
        // PIN lock still hides who calls.
        val calls = (application as AirChatPlusApp).core.calls
        lifecycleScope.launch {
            calls.states.collect { call ->
                setShowWhenLocked(call != null)
                setTurnScreenOn(call != null)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Answer on the notification: answered here, once the microphone may be used. */
    private fun handle(intent: Intent?) {
        if (intent?.action != ACTION_ANSWER) return
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            (application as AirChatPlusApp).core.calls.answer()
        }
    }
}
