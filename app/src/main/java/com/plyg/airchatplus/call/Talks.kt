package com.plyg.airchatplus.call

import android.content.Context
import com.plyg.airchat.audio.OggOpus
import com.plyg.airchat.audio.VOICE_RATE
import com.plyg.airchat.audio.VoiceEngine
import com.plyg.airchatplus.AppCore
import com.plyg.airchatplus.core.CallEndReason
import com.plyg.airchatplus.core.CallStep
import com.plyg.airchatplus.core.CoreEvent
import com.plyg.airchatplus.core.talkVoiceMime
import com.plyg.airchatplus.mailbox.Relays
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** This device's talk while the button is held: reaching the contact, heard live, or recorded. */
enum class TalkPhase { Connecting, Live, Recording }

/** A talk under way: this device's ([phase] set), or the contact's that plays here. */
data class TalkUi(val id: ByteArray, val contact: Long, val phase: TalkPhase? = null) {
    val talking: Boolean get() = phase != null
}

/**
 * Push-to-talk with a contact (protocol §17.3). Held, the button talks: the core carries the audio
 * over the talk's room while the contact listens; whatever it says is recorded too, and if the talk
 * is not heard live (turned down, the contact busy or away, the link lost) it goes as a voice message
 * when the button is let go. The contact's talk plays at once, out loud, while this device listens
 * to it ([AppCore.updateTalkListener]). One talk at a time, and none during a call.
 */
class Talks(private val context: Context, private val core: AppCore, private val relays: Relays) {
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private var ticking: ScheduledFuture<*>? = null
    @Volatile private var engine: VoiceEngine? = null
    private val state = MutableStateFlow<TalkUi?>(null)
    val states: StateFlow<TalkUi?> = state.asStateFlow()
    /** The packets of this device's talk so far, for a voice message. */
    private val recording = ArrayList<ByteArray>()
    /** Turned down or lost: from then on the talk is only recorded. */
    @Volatile private var voiceOnly = false

    /** The button is pressed in the conversation with [contact]; the microphone is granted. */
    fun press(contact: Long) = worker.execute {
        if (state.value != null || core.calls.states.value != null) return@execute
        val device = core.device ?: return@execute
        val id = runCatching { device.startTalk(core.transport, contact) }.getOrNull() ?: return@execute
        voiceOnly = false
        synchronized(recording) { recording.clear() }
        state.value = TalkUi(id, contact, TalkPhase.Connecting)
        relays.sync()
        tick()
        engine = VoiceEngine(context, { target, max -> CoreJitter(target, max) }) { packet -> captured(id, packet) }
            .apply {
                open(loud = true)
                startSending()
            }
    }

    /** The button is let go: the talk ends, or goes as a voice message if it was not heard live. */
    fun release() = worker.execute {
        val talk = state.value?.takeIf { it.talking } ?: return@execute
        state.value = null
        stopEngine()
        sealed { core.device?.endTalk(talk.id) }?.let(::events)
        val packets = synchronized(recording) { ArrayList(recording).also { recording.clear() } }
        try {
            if ((voiceOnly || talk.phase != TalkPhase.Live) && packets.size >= MIN_PACKETS) {
                sendVoiceMessage(talk.contact, packets)
            }
        } finally {
            packets.forEach { it.fill(0) }
        }
    }

    /** The talk events among `events`, and audio of the talk playing here, taken here; the others are returned. */
    fun take(events: List<CoreEvent>): List<CoreEvent> {
        val (talks, others) = events.partition {
            it is CoreEvent.TalkStarted || it is CoreEvent.TalkEnded || it is CoreEvent.TalkLive ||
                (it is CoreEvent.CallAudio && state.value?.id?.contentEquals(it.call) == true)
        }
        talks.forEach(::on)
        return others
    }

    fun stop() = worker.execute {
        state.value = null
        stopEngine()
        synchronized(recording) {
            recording.forEach { it.fill(0) }
            recording.clear()
        }
    }

    private fun on(event: CoreEvent) {
        when (event) {
            is CoreEvent.TalkLive -> update(event.talk) { if (voiceOnly) it else it.copy(phase = TalkPhase.Live) }
            is CoreEvent.TalkStarted -> {
                if (state.value != null || core.calls.states.value != null) return
                state.value = TalkUi(event.talk, event.contact)
                worker.execute {
                    tick()
                    engine = VoiceEngine(context, { target, max -> CoreJitter(target, max) }) { it.fill(0) }.apply {
                        open(loud = true)
                        startPlaying(chirp = true)
                    }
                }
            }
            is CoreEvent.TalkEnded -> {
                val talk = state.value?.takeIf { it.id.contentEquals(event.talk) } ?: return
                if (talk.talking) {
                    // Not heard live: the button still held, what is said is recorded only.
                    if (event.reason != CallEndReason.HUNG_UP) {
                        voiceOnly = true
                        state.value = talk.copy(phase = TalkPhase.Recording)
                    }
                } else {
                    state.value = null
                    worker.execute(::stopEngine)
                }
            }
            is CoreEvent.CallAudio -> engine?.push(event.from, event.seq.toUInt(), event.packet)
            else -> {}
        }
    }

    /** The microphone's next packet, on the capture thread: recorded, and sent while heard live. */
    private fun captured(id: ByteArray, packet: ByteArray) {
        val full = synchronized(recording) {
            if (recording.size < MAX_PACKETS) recording.add(packet.copyOf())
            recording.size >= MAX_PACKETS
        }
        val step = if (voiceOnly) null else sealed { core.device?.callAudio(id, packet) }
        packet.fill(0)
        step?.let(::events)
        // As long as a voice message may be: it goes now.
        if (full) release()
    }

    private fun sendVoiceMessage(contact: Long, packets: List<ByteArray>) {
        val ogg = OggOpus.mux(packets, VOICE_RATE)
        val name = "voice-" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + ".ogg"
        try {
            core.device?.sendFile(core.transport, contact, ogg, talkVoiceMime(), name)
        } catch (_: Exception) {
            return
        } finally {
            ogg.fill(0)
        }
        core.refresh()
        core.transferFiles()
    }

    private fun stopEngine() {
        engine?.close()
        engine = null
        ticking?.cancel(false)
        ticking = null
    }

    /** Ticks the core every second while a talk is on: a talk heard nothing from for 5 s is over. */
    private fun tick() {
        if (ticking != null) return
        ticking = worker.scheduleWithFixedDelay({
            val device = core.device ?: return@scheduleWithFixedDelay
            sealed { device.callTick() }?.let(::events)
        }, 1, 1, TimeUnit.SECONDS)
    }

    /** Calls the core and hands what it sealed to the relay sockets under [AppCore.sealing], in order. */
    private fun sealed(call: () -> CallStep?): CallStep? = synchronized(core.sealing) {
        val step = runCatching(call).getOrNull() ?: return null
        step.send.forEach { relays.send(it.room, it.frame) }
        step.close.forEach { relays.close(it) }
        step
    }

    private fun events(step: CallStep) {
        if (step.events.isNotEmpty()) core.onEvents(step.events)
    }

    private fun update(id: ByteArray, change: (TalkUi) -> TalkUi) {
        val talk = state.value ?: return
        if (talk.id.contentEquals(id)) state.value = change(talk)
    }

    companion object {
        /** A voice message is an Ogg Opus file (protocol §8.4); a talk's says so (§17.3). */
        const val VOICE_MIME = "audio/ogg"
        /** Shorter than half a second: a tap, not a message. */
        private const val MIN_PACKETS = 25
        /** 5 minutes of 20 ms packets. */
        private const val MAX_PACKETS = 15_000
    }
}
