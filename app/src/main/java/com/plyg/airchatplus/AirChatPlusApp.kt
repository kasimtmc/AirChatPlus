package com.plyg.airchatplus

import android.app.Application

class AirChatPlusApp : Application() {
    lateinit var core: AppCore
        private set

    override fun onCreate() {
        super.onCreate()
        core = AppCore(this)
    }
}
