package com.plyg.airchatplus.call

import android.Manifest
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Runs while a call goes on, so the microphone, and the camera in a video call, go on while the app
 * is away (Android lets an app use them in the background only from such a service). Started while
 * the app is in front: when a call is placed or answered.
 */
class CallService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val camera = intent?.getBooleanExtra(EXTRA_CAMERA, false) == true &&
            checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        val microphone = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        val types = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            (if (microphone) ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE else 0) or
                (if (camera) ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA else 0)
        } else {
            0
        }
        runCatching { ServiceCompat.startForeground(this, CallNotifications.ID_ONGOING, CallNotifications.ongoing(this), types) }
            .onFailure { stopSelf() }
        return START_NOT_STICKY
    }

    companion object {
        private const val EXTRA_CAMERA = "camera"

        fun start(context: Context, camera: Boolean) {
            runCatching {
                ContextCompat.startForegroundService(context, Intent(context, CallService::class.java).putExtra(EXTRA_CAMERA, camera))
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, CallService::class.java))
        }
    }
}
