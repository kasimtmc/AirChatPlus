package com.plyg.airchatplus.call

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.SurfaceTexture
import android.view.Surface
import com.plyg.airchat.audio.Jitter
import com.plyg.airchat.audio.VoiceEngine
import com.plyg.airchat.video.CameraSender
import com.plyg.airchat.video.VideoFormat
import com.plyg.airchat.video.VideoFrame
import com.plyg.airchat.video.VideoReceiver
import com.plyg.airchatplus.AppCore
import com.plyg.airchatplus.core.CallEndReason
import com.plyg.airchatplus.core.CallMember
import com.plyg.airchatplus.core.CallStep
import com.plyg.airchatplus.core.Camera
import com.plyg.airchatplus.core.CoreEvent
import com.plyg.airchatplus.core.JitterBuffer
import com.plyg.airchatplus.core.Playout
import com.plyg.airchatplus.mailbox.Relays
import java.util.concurrent.ConcurrentHashMap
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
    /** The contact called, or 0 in a group call. */
    val contact: Long,
    val phase: CallPhase,
    /** Offered as a video call. */
    val video: Boolean = false,
    val answeredAt: Long? = null,
    val ended: CallEndReason? = null,
    /** The loudspeaker instead of the earpiece. */
    val speaker: Boolean = false,
    /** This device's camera is on, and which one. */
    val camera: Boolean = false,
    val frontCamera: Boolean = true,
    /** The contact's camera, as it says. */
    val remoteCamera: Camera = Camera.OFF,
    /** The contact's picture as it comes, once frames do. */
    val remoteFormat: VideoFormat? = null,
    /** The group called, in a group call (§17.2). */
    val group: Long? = null,
    /** Who else is in the group call. */
    val members: List<CallMember> = emptyList(),
    /** The cameras of the others in the group call, and their pictures as they come, by number. */
    val memberCameras: Map<Long, Camera> = emptyMap(),
    val memberFormats: Map<Long, VideoFormat> = emptyMap(),
) {
    /** In a group call, a camera may go on while fewer than four are on. */
    val groupCameraRoom: Boolean get() = memberCameras.count { it.value == Camera.ON } < MAX_GROUP_CAMERAS

    companion object {
        const val MAX_GROUP_CAMERAS = 4
    }
}

/**
 * The call under way (protocol §17): the core runs it; this carries its frames to the relay room,
 * the microphone's packets and the camera's frames to the core, the contact's audio to the speaker
 * and its video to the screen, and ticks the core every second. One call at a time.
 *
 * A group call (§17.2) goes through its one room: everyone's audio is mixed, and the pictures of
 * those whose cameras are on (four at most) are decoded each on its own.
 *
 * Video (§8.6) goes over the relay from the start: the camera runs while it is on and the call
 * screen shows its preview, and the contact's picture is decoded while the screen shows it.
 */
class Calls(private val context: Context, private val core: AppCore, private val relays: Relays) {
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private var ticking: ScheduledFuture<*>? = null
    private var engine: VoiceEngine? = null
    private var sender: CameraSender? = null
    private var receiver: VideoReceiver? = null
    private var preview: SurfaceTexture? = null
    private var remoteTexture: SurfaceTexture? = null
    private var remoteSurface: Surface? = null
    /** A group call: the textures the participants' pictures are drawn on, and their decoders. */
    private val memberViews = mutableMapOf<Long, Pair<SurfaceTexture, Surface>>()
    private val memberReceivers = ConcurrentHashMap<Long, VideoReceiver>()
    /** What the core was last told of the camera. */
    private var announced: Camera? = null
    /** The call whose frames the camera sends now; null while it sends none. */
    @Volatile private var sendingFor: ByteArray? = null
    private val state = MutableStateFlow<CallUi?>(null)
    val states: StateFlow<CallUi?> = state.asStateFlow()
    private val ringer = Ringer(context)

    /** Calls a contact; a video call starts with the camera on. */
    fun start(contact: Long, video: Boolean) = worker.execute {
        val device = core.device ?: return@execute
        val id = runCatching { device.startCall(core.transport, contact, video) }.getOrNull() ?: return@execute
        state.value = CallUi(id, contact, CallPhase.Calling, video = video, speaker = video, camera = video)
        // Placed from the app in front: the service that keeps the microphone going can start now.
        CallService.start(context, video)
        tick()
        relays.sync()
        updateVideo()
    }

    /** Calls a group; the call is on for this device at once, a video call with the camera on. */
    fun startGroup(group: Long, video: Boolean) = worker.execute {
        val device = core.device ?: return@execute
        val id = runCatching { device.startGroupCall(core.transport, group, video) }.getOrNull() ?: return@execute
        state.value = CallUi(id, 0, CallPhase.Calling, video = video, speaker = video, camera = video, group = group)
        CallService.start(context, video)
        tick()
        relays.sync()
        startVoice(id)
        updateVideo()
    }

    fun answer() = worker.execute {
        val call = state.value?.takeIf { it.phase == CallPhase.RingingHere } ?: return@execute
        stopRinging()
        val step = sealed { core.device?.answerCall(call.id) } ?: return@execute
        CallService.start(context, call.video)
        // Only the caller hears of the answer; here the call is on now.
        update(call.id) {
            it.copy(
                phase = CallPhase.Talking,
                answeredAt = System.currentTimeMillis(),
                camera = it.video && cameraPermitted(),
                speaker = it.video,
            )
        }
        startVoice(call.id)
        events(step)
        updateVideo()
    }

    /** Plays the call on the loudspeaker, or on the earpiece again. */
    fun setSpeaker(on: Boolean) = worker.execute {
        engine?.speaker = on
        state.value = state.value?.copy(speaker = on)
    }

    /** Turns this device's camera on or off; the caller checked the permission. */
    fun setCamera(on: Boolean) = worker.execute {
        val call = state.value?.takeIf { it.phase != CallPhase.Ended } ?: return@execute
        // Four cameras at most in a group call.
        if (on && !call.camera && call.group != null && !call.groupCameraRoom) return@execute
        state.value = call.copy(camera = on && cameraPermitted())
        // Turned on from the screen: the service may now use the camera in the background too.
        if (on && !call.camera) CallService.start(context, true)
        updateVideo()
    }

    fun switchCamera() = worker.execute {
        val call = state.value?.takeIf { it.camera } ?: return@execute
        state.value = call.copy(frontCamera = !call.frontCamera)
        sender?.switchCamera()
    }

    /** The local preview's texture while the call screen shows it, null when it goes. */
    fun setPreview(texture: SurfaceTexture?) = worker.execute {
        val old = preview
        if (old === texture) return@execute
        preview = texture
        val sender = sender
        if (sender != null) sender.setPreview(texture) { old?.release() } else old?.release()
        updateVideo()
    }

    /** The texture the contact's picture is drawn on, while shown; null when it goes. */
    fun setRemoteView(texture: SurfaceTexture?) = worker.execute {
        val (old, oldSurface) = remoteTexture to remoteSurface
        if (old === texture) return@execute
        remoteTexture = texture
        remoteSurface = texture?.let { Surface(it) }
        val release: () -> Unit = {
            oldSurface?.release()
            old?.release()
        }
        val receiver = receiver
        if (receiver != null) receiver.setSurface(remoteSurface, release) else release()
        updateVideo()
    }

    /** The texture a group call participant's picture is drawn on, while shown; null when it goes. */
    fun setMemberView(member: Long, texture: SurfaceTexture?) = worker.execute {
        val old = memberViews[member]
        if (old?.first === texture) return@execute
        if (texture != null) memberViews[member] = texture to Surface(texture) else memberViews.remove(member)
        val release: () -> Unit = {
            old?.second?.release()
            old?.first?.release()
        }
        val receiver = memberReceivers[member]
        if (receiver != null) receiver.setSurface(memberViews[member]?.second, release) else release()
        updateVideo()
    }

    fun hangUp() = worker.execute {
        stopRinging()
        val call = state.value ?: return@execute
        if (call.phase == CallPhase.Ended) {
            state.value = null
            return@execute
        }
        sealed { core.device?.hangUp(call.id) }?.let(::events)
    }

    /** The call events among `events`, taken here; the others are returned. */
    fun take(events: List<CoreEvent>): List<CoreEvent> {
        val (calls, others) = events.partition {
            it is CoreEvent.CallRinging || it is CoreEvent.CallReached || it is CoreEvent.CallAccepted ||
                it is CoreEvent.CallEnded || it is CoreEvent.CallAudio || it is CoreEvent.CallCamera ||
                it is CoreEvent.CallVideo || it is CoreEvent.KeyFrameWanted ||
                it is CoreEvent.GroupCallRinging || it is CoreEvent.GroupCallChanged
        }
        calls.forEach(::on)
        return others
    }

    fun stop() = worker.execute {
        state.value = null
        endMedia()
    }

    private fun on(event: CoreEvent) {
        when (event) {
            is CoreEvent.CallRinging ->
                ring(CallUi(event.call, event.contact, CallPhase.RingingHere, video = event.video))
            is CoreEvent.GroupCallRinging ->
                ring(CallUi(event.call, 0, CallPhase.RingingHere, video = event.video, group = event.group))
            is CoreEvent.GroupCallChanged -> {
                update(event.call) {
                    val present = event.members.map { m -> m.member }.toSet()
                    val changed = it.copy(
                        members = event.members,
                        memberCameras = it.memberCameras.filterKeys { m -> m in present },
                        memberFormats = it.memberFormats.filterKeys { m -> m in present },
                    )
                    // Our group call is on once someone answers.
                    if (it.phase == CallPhase.Calling && event.members.isNotEmpty()) {
                        changed.copy(phase = CallPhase.Talking, answeredAt = System.currentTimeMillis())
                    } else {
                        changed
                    }
                }
                worker.execute(::updateVideo)
            }
            is CoreEvent.CallReached -> update(event.call) { it.copy(phase = CallPhase.RingingThere) }
            is CoreEvent.CallAccepted -> {
                update(event.call) { it.copy(phase = CallPhase.Talking, answeredAt = System.currentTimeMillis()) }
                worker.execute {
                    startVoice(event.call)
                    updateVideo()
                }
            }
            is CoreEvent.CallEnded -> {
                update(event.call) { it.copy(phase = CallPhase.Ended, ended = event.reason) }
                worker.execute {
                    endMedia()
                    // The ended call stays on screen a moment.
                    worker.schedule({ if (state.value?.phase == CallPhase.Ended) state.value = null }, 2, TimeUnit.SECONDS)
                }
            }
            is CoreEvent.CallAudio -> {
                val call = state.value ?: return
                if (call.id.contentEquals(event.call)) engine?.push(event.from, event.seq.toUInt(), event.packet)
            }
            is CoreEvent.CallCamera -> update(event.call) {
                if (it.group != null) {
                    val formats = if (event.state == Camera.ON) it.memberFormats else it.memberFormats - event.from
                    it.copy(memberCameras = it.memberCameras + (event.from to event.state), memberFormats = formats)
                } else {
                    it.copy(remoteCamera = event.state, remoteFormat = if (event.state == Camera.ON) it.remoteFormat else null)
                }
            }
            is CoreEvent.CallVideo -> {
                val call = state.value
                val receiver = if (call?.group != null) memberReceivers[event.from] else receiver
                if (call != null && receiver != null && call.id.contentEquals(event.call)) {
                    receiver.push(
                        VideoFrame(
                            event.call,
                            event.from,
                            event.key,
                            event.rotation.toInt(),
                            event.width.toInt(),
                            event.height.toInt(),
                            event.frame,
                        ),
                    )
                } else {
                    event.frame.fill(0)
                }
            }
            is CoreEvent.KeyFrameWanted -> sender?.requestKeyFrame()
            else -> {}
        }
    }

    private fun ring(call: CallUi) {
        state.value = call
        worker.execute {
            tick()
            ringer.start()
            // Away, or the phone locked: the call opens the app full screen.
            if (!core.visible) CallNotifications.incoming(context)
        }
    }

    /**
     * Starts and stops the camera and the decoder, and tells the core what the camera does, after
     * anything that bears on it changed: the call, the camera choice, the views. On the worker.
     */
    private fun updateVideo() {
        val call = state.value?.takeIf { it.phase != CallPhase.Ended && it.phase != CallPhase.RingingHere }
        val runCamera = call != null && call.camera && preview != null && cameraPermitted()
        if (runCamera && sender == null) {
            var started: CameraSender? = null
            // Stopped by itself (another app took it, or it failed): it counts as turned off. A
            // camera this closed itself is no longer `sender` by then and counts as nothing.
            started = CameraSender(context, false, ::sendFrame) {
                worker.execute { if (sender === started) setCamera(false) }
            }.also {
                it.open(call.frontCamera)
                it.setPreview(preview)
            }
            sender = started
        } else if (!runCamera && sender != null) {
            sender?.close()
            sender = null
        }
        val camera = when {
            call == null || !call.camera -> Camera.OFF
            runCamera -> Camera.ON
            else -> Camera.PAUSED
        }
        val sending = call != null && camera == Camera.ON && call.phase == CallPhase.Talking
        sendingFor = if (sending) call.id else null
        sender?.setSending(sending)
        if (call != null && call.phase == CallPhase.Talking && camera != announced) {
            announced = camera
            sealed { core.device?.setCamera(call.id, camera) }?.let(::events)
        }
        val show = call != null && call.group == null && call.phase == CallPhase.Talking && remoteSurface != null
        if (show && receiver == null) {
            val (id, contact) = call.id to call.contact
            receiver = VideoReceiver(
                onNeedKeyFrame = {
                    worker.execute { sealed { core.device?.requestKeyFrame(id, contact) }?.let(::events) }
                },
                onFormat = { format -> worker.execute { update(id) { it.copy(remoteFormat = format) } } },
            ).also { it.setSurface(remoteSurface) }
        } else if (!show && receiver != null) {
            receiver?.close()
            receiver = null
        }
        // A group call: a decoder for each participant whose picture is shown.
        val groupCall = call?.takeIf { it.group != null && it.phase == CallPhase.Talking }
        val shown = groupCall?.let { c -> memberViews.keys.filter { m -> c.members.any { it.member == m } }.toSet() }.orEmpty()
        for (member in memberReceivers.keys - shown) memberReceivers.remove(member)?.close()
        for (member in shown - memberReceivers.keys) {
            val id = groupCall?.id ?: break
            memberReceivers[member] = VideoReceiver(
                onNeedKeyFrame = {
                    worker.execute { sealed { core.device?.requestKeyFrame(id, member) }?.let(::events) }
                },
                onFormat = { format ->
                    worker.execute { update(id) { it.copy(memberFormats = it.memberFormats + (member to format)) } }
                },
            ).also { it.setSurface(memberViews[member]?.second) }
        }
    }

    /** An encoded frame of the camera, on the camera thread: the core seals it, the relay carries it. */
    private fun sendFrame(frame: ByteArray, key: Boolean, rotation: Int, width: Int, height: Int) {
        val id = sendingFor
        val step = if (id == null) {
            null
        } else {
            sealed { core.device?.callVideo(id, key, rotation.toUByte(), width.toUShort(), height.toUShort(), frame) }
        }
        frame.fill(0)
        step?.let(::events)
    }

    private fun stopRinging() {
        ringer.stop()
        CallNotifications.cancelIncoming(context)
    }

    /** The call is over: microphone, speaker, camera and decoder stop. */
    private fun endMedia() {
        stopRinging()
        CallService.stop(context)
        engine?.close()
        engine = null
        sendingFor = null
        sender?.close()
        sender = null
        receiver?.close()
        receiver = null
        memberReceivers.values.forEach { it.close() }
        memberReceivers.clear()
        announced = null
        ticking?.cancel(false)
        ticking = null
    }

    /** Ticks the core every second while a call is on. */
    private fun tick() {
        if (ticking != null) return
        ticking = worker.scheduleWithFixedDelay({
            val device = core.device ?: return@scheduleWithFixedDelay
            sealed { device.callTick() }?.let(::events)
        }, 1, 1, TimeUnit.SECONDS)
    }

    private fun startVoice(call: ByteArray) {
        if (engine != null) return
        engine = VoiceEngine(context, { target, max -> CoreJitter(target, max) }) { packet ->
            // From the capture thread: the core seals it, the relay carries it.
            val step = sealed { core.device?.callAudio(call, packet) }
            packet.fill(0)
            step?.let(::events)
        }.apply {
            open(loud = state.value?.video == true)
            speaker = state.value?.speaker
            startPlaying()
            startSending()
        }
    }

    private fun cameraPermitted() =
        context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    /**
     * Calls the core and hands what it sealed to the relay sockets under [AppCore.sealing], so the
     * link's records leave in the order they were numbered.
     */
    private fun sealed(call: () -> CallStep?): CallStep? = synchronized(core.sealing) {
        val step = runCatching(call).getOrNull() ?: return null
        step.send.forEach { relays.send(it.room, it.frame) }
        step.close.forEach { relays.close(it) }
        step
    }

    /** What a step told, outside the lock. */
    private fun events(step: CallStep) {
        if (step.events.isNotEmpty()) core.onEvents(step.events)
    }

    private fun update(id: ByteArray, change: (CallUi) -> CallUi) {
        val call = state.value ?: return
        if (call.id.contentEquals(id)) state.value = change(call)
    }
}

/** airchat-media's jitter buffer, through the core's FFI. */
internal class CoreJitter(target: UInt, max: UInt) : Jitter {
    private val buffer = JitterBuffer(target, max)

    override fun push(seq: UInt, packet: ByteArray) = buffer.push(seq, packet)

    override fun next(): ByteArray? = (buffer.pop() as? Playout.Packet)?.data
}
