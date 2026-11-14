package com.plyg.airchatplus.call

import android.content.Context
import com.plyg.airchat.audio.Jitter
import com.plyg.airchat.audio.VoiceEngine
import com.plyg.airchatplus.AppCore
import com.plyg.airchatplus.core.CallEndReason
import com.plyg.airchatplus.core.CallStep
import com.plyg.airchatplus.core.CoreEvent
import com.plyg.airchatplus.core.JitterBuffer
import com.plyg.airchatplus.core.Playout
import com.plyg.airchatplus.mailbox.Relays
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Where a call stands, as the call screen shows it. */
enum class CallPhase { Calling, RingingThere, RingingHere, Talking, Ended }

data class CallUi(
    val id: ByteArray,
    val contact: Long,
    val phase: CallPhase,
    val answeredAt: Long? = null,
    val ended: CallEndReason? = null,
    /** The loudspeaker instead of the earpiece. */
    val speaker: Boolean = false,
)

/**
 * The call under way (protocol §17): the core runs it; this carries its frames to the relay room,
 * the microphone's packets to the core and the contact's to the speaker, and ticks it every second.
 * One call at a time. Voice only for now.
 */
class Calls(private val context: Context, private val core: AppCore, private val relays: Relays) {
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private var ticking: ScheduledFuture<*>? = null
    private var engine: VoiceEngine? = null
    private val state = MutableStateFlow<CallUi?>(null)
    val states: StateFlow<CallUi?> = state.asStateFlow()

    fun start(contact: Long) = worker.execute {
        val device = core.device ?: return@execute
        val id = runCatching { device.startCall(core.transport, contact, false) }.getOrNull() ?: return@execute
        state.value = CallUi(id, contact, CallPhase.Calling)
        tick()
        relays.sync()
    }

    fun answer() = worker.execute {
        val call = state.value?.takeIf { it.phase == CallPhase.RingingHere } ?: return@execute
        val step = runCatching { core.device?.answerCall(call.id) }.getOrNull() ?: return@execute
        // Only the caller hears of the answer; here the call is on now.
        update(call.id) { it.copy(phase = CallPhase.Talking, answeredAt = System.currentTimeMillis()) }
        startVoice(call.id)
        apply(step)
    }

    /** Plays the call on the loudspeaker, or on the earpiece again. */
    fun setSpeaker(on: Boolean) = worker.execute {
        engine?.speaker = on
        state.value = state.value?.copy(speaker = on)
    }

    fun hangUp() = worker.execute {
        val call = state.value ?: return@execute
        if (call.phase == CallPhase.Ended) {
            state.value = null
            return@execute
        }
        runCatching { core.device?.hangUp(call.id) }.getOrNull()?.let(::apply)
    }

    /** The call events among `events`, taken here; the others are returned. */
    fun take(events: List<CoreEvent>): List<CoreEvent> {
        val (calls, others) = events.partition {
            it is CoreEvent.CallRinging || it is CoreEvent.CallReached || it is CoreEvent.CallAccepted ||
                it is CoreEvent.CallEnded || it is CoreEvent.CallAudio || it is CoreEvent.CallCamera ||
                it is CoreEvent.CallVideo || it is CoreEvent.KeyFrameWanted
        }
        calls.forEach(::on)
        return others
    }

    fun stop() = worker.execute {
        engine?.close()
        engine = null
        ticking?.cancel(false)
        ticking = null
        state.value = null
    }

    private fun on(event: CoreEvent) {
        when (event) {
            is CoreEvent.CallRinging -> {
                state.value = CallUi(event.call, event.contact, CallPhase.RingingHere)
                worker.execute { tick() }
            }
            is CoreEvent.CallReached -> update(event.call) { it.copy(phase = CallPhase.RingingThere) }
            is CoreEvent.CallAccepted -> {
                update(event.call) { it.copy(phase = CallPhase.Talking, answeredAt = System.currentTimeMillis()) }
                worker.execute { startVoice(event.call) }
            }
            is CoreEvent.CallEnded -> {
                update(event.call) { it.copy(phase = CallPhase.Ended, ended = event.reason) }
                worker.execute {
                    engine?.close()
                    engine = null
                    ticking?.cancel(false)
                    ticking = null
                    // The ended call stays on screen a moment.
                    worker.schedule({ if (state.value?.phase == CallPhase.Ended) state.value = null }, 2, TimeUnit.SECONDS)
                }
            }
            is CoreEvent.CallAudio -> {
                val call = state.value ?: return
                if (call.id.contentEquals(event.call)) engine?.push(call.contact, event.seq.toUInt(), event.packet)
            }
            else -> {}
        }
    }

    /** Ticks the core every second while a call is on. */
    private fun tick() {
        if (ticking != null) return
        ticking = worker.scheduleWithFixedDelay({
            val device = core.device ?: return@scheduleWithFixedDelay
            apply(device.callTick())
        }, 1, 1, TimeUnit.SECONDS)
    }

    private fun startVoice(call: ByteArray) {
        if (engine != null) return
        engine = VoiceEngine(context, { target, max -> CoreJitter(target, max) }) { packet ->
            // From the capture thread: the core seals it, the relay carries it.
            val step = runCatching { core.device?.callAudio(call, packet) }.getOrNull()
            packet.fill(0)
            step?.let(::apply)
        }.apply {
            open(loud = false)
            speaker = state.value?.speaker
            startPlaying()
            startSending()
        }
    }

    private fun apply(step: CallStep) {
        step.send.forEach { relays.send(it.room, it.frame) }
        step.close.forEach { relays.close(it) }
        if (step.events.isNotEmpty()) core.onEvents(step.events)
    }

    private fun update(id: ByteArray, change: (CallUi) -> CallUi) {
        val call = state.value ?: return
        if (call.id.contentEquals(id)) state.value = change(call)
    }
}

/** airchat-media's jitter buffer, through the core's FFI. */
private class CoreJitter(target: UInt, max: UInt) : Jitter {
    private val buffer = JitterBuffer(target, max)

    override fun push(seq: UInt, packet: ByteArray) = buffer.push(seq, packet)

    override fun next(): ByteArray? = (buffer.pop() as? Playout.Packet)?.data
}
