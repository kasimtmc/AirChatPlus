package com.plyg.airchatplus.mailbox

import com.plyg.airchatplus.AppCore
import java.util.concurrent.ConcurrentHashMap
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
 * Relay rooms (protocol §15): one WebSocket per room the core wants to be in, for a call (§17).
 * The core runs the link; this only carries its frames, one at a time, in order.
 */
class Relays(private val core: AppCore, private val url: String) {
    // A call's room whose connection went is noticed soon, and joined again (§17.1).
    private val client = OkHttpClient.Builder()
        .pingInterval(5, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()
    private val worker = Executors.newSingleThreadScheduledExecutor()
    /** Open rooms, by room id in hex. */
    private val open = ConcurrentHashMap<String, WebSocket>()

    init {
        // Files wait up to three hours: look again every minute for rooms to open or give up.
        worker.scheduleWithFixedDelay({ sync() }, 1, 1, TimeUnit.MINUTES)
    }

    /** Opens the rooms the core wants that are not open yet. */
    fun sync() = worker.execute {
        val device = core.device ?: return@execute
        val jobs = runCatching { device.relays() }.getOrNull() ?: return@execute
        for (job in jobs) {
            val key = job.room.toHex()
            if (open.containsKey(key)) continue
            val socket = client.newWebSocket(Request.Builder().url(url).build(), Listener(job.room, job.join))
            open[key] = socket
        }
    }

    /**
     * A frame a call wants sent in its room, at once: the caller holds [AppCore.sealing], so frames
     * leave in the order the core sealed them.
     */
    fun send(room: ByteArray, frame: ByteArray) {
        open[room.toHex()]?.send(frame.toByteString())
    }

    /** Leaves a room whose call ended, once what was queued for it is sent. */
    fun close(room: ByteArray) = worker.execute {
        open[room.toHex()]?.close(1000, null)
    }

    fun stopAll() {
        open.values.forEach { it.close(1000, null) }
        open.clear()
    }

    private inner class Listener(private val room: ByteArray, private val join: ByteArray) : WebSocketListener() {
        private var ready = false

        override fun onOpen(webSocket: WebSocket, response: Response) {
            webSocket.send(join.toByteString())
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            worker.execute {
                val device = core.device ?: return@execute webSocket.cancel()
                val frame = bytes.toByteArray()
                // Sealed and sent under one lock, so the link's records leave in their order.
                val step = synchronized(core.sealing) {
                    val step = try {
                        if (!ready) {
                            // The relay's answer to the join: ready, or refused.
                            if (!(frame.size == 2 && frame[0] == 0.toByte() && frame[1] == 0xa1.toByte())) {
                                webSocket.close(1000, null)
                                return@execute
                            }
                            ready = true
                            device.relayReady(room)
                        } else {
                            device.relayFrame(room, frame)
                        }
                    } catch (_: Exception) {
                        webSocket.close(1000, null)
                        return@execute
                    }
                    step.send.forEach { webSocket.send(it.toByteString()) }
                    step
                }
                if (step.done) webSocket.close(1000, null)
                core.onEvents(step.events)
            }
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = ended()

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = ended()

        private fun ended() {
            open.remove(room.toHex())
            worker.execute { core.device?.relayClosed(room) }
        }
    }

    private companion object {
        fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
    }
}
