package com.plyg.airchatplus.mailbox

import com.plyg.airchatplus.AppCore
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The mailbox connection (protocol §14.6): one WebSocket to the server while signed in. Frames go
 * to the core one at a time; what it answers goes back. Reconnects with a growing pause.
 */
class Mailbox(private val core: AppCore, private val url: String) {
    private val client = OkHttpClient.Builder()
        .pingInterval(30, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()
    /** One at a time, in order: frames, and reconnecting. */
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private var socket: WebSocket? = null
    private var running = false
    private var pauseSeconds = 1L

    @Synchronized
    fun start() {
        if (running) return
        running = true
        pauseSeconds = 1
        connect()
    }

    init {
        // Static keys are renewed weekly (protocol §6.9), also while the connection stays open.
        worker.scheduleWithFixedDelay({ if (core.states.value.connected) maintain() }, 6, 6, TimeUnit.HOURS)
    }

    @Synchronized
    fun stop() {
        running = false
        socket?.close(1000, null)
        socket = null
        core.onConnected(false)
    }

    /** The device has a network again: connect now rather than after the pause. */
    @Synchronized
    fun networkBack() {
        pauseSeconds = 1
        connect()
    }

    @Synchronized
    private fun connect() {
        // Already connected, or connecting: a reconnect scheduled earlier finds nothing to do.
        if (!running || socket != null) return
        socket = client.newWebSocket(Request.Builder().url(url).build(), Listener())
    }

    private inner class Listener : WebSocketListener() {
        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            worker.execute {
                val device = core.device ?: return@execute
                val result = try {
                    device.onFrame(core.transport, bytes.toByteArray())
                } catch (_: Exception) {
                    webSocket.close(1000, null)
                    return@execute
                }
                result.reply?.let { reply ->
                    webSocket.send(reply.toByteString())
                    if (!core.states.value.connected) opened()
                }
                if (result.close) webSocket.close(1000, null)
                core.onEvents(result.events)
            }
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = lost(webSocket)

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = lost(webSocket)
    }

    /** Connected and opened: renew keys when due, publish and send what waited. */
    private fun opened() {
        pauseSeconds = 1
        core.onConnected(true)
        maintain()
    }

    private fun maintain() {
        val device = core.device ?: return
        runCatching { device.maintain(core.transport) }
    }

    private fun lost(webSocket: WebSocket) {
        synchronized(this) {
            if (webSocket != socket) return
            socket = null
        }
        core.onConnected(false)
        val pause = pauseSeconds
        pauseSeconds = (pauseSeconds * 2).coerceAtMost(MAX_PAUSE_SECONDS)
        worker.schedule({ connect() }, pause, TimeUnit.SECONDS)
    }

    private companion object {
        const val MAX_PAUSE_SECONDS = 60L
    }
}
