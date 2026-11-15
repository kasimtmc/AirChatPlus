package com.plyg.airchatplus

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import com.plyg.airchatplus.account.HttpTransport
import com.plyg.airchatplus.account.PinStore
import com.plyg.airchatplus.call.Calls
import com.plyg.airchatplus.call.Talks
import com.plyg.airchatplus.core.CallLogRecord
import com.plyg.airchatplus.core.ContactRecord
import com.plyg.airchatplus.core.CoreDevice
import com.plyg.airchatplus.core.CoreEvent
import com.plyg.airchatplus.core.GroupMessageRecord
import com.plyg.airchatplus.core.GroupRecord
import com.plyg.airchatplus.core.MessageRecord
import com.plyg.airchatplus.core.RequestRecord
import com.plyg.airchatplus.core.TalkSettings
import com.plyg.airchatplus.core.createDevice
import com.plyg.airchatplus.core.deviceExists
import com.plyg.airchatplus.core.unlockDevice
import com.plyg.airchatplus.mailbox.Mailbox
import com.plyg.airchatplus.mailbox.MailboxService
import com.plyg.airchatplus.mailbox.Relays
import java.io.File
import java.net.URL
import java.time.LocalTime
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class Phase { NoPin, Locked, SignedOut, SignedIn }

data class CoreState(
    val phase: Phase,
    val address: String? = null,
    val contacts: List<ContactRecord> = emptyList(),
    val requests: List<RequestRecord> = emptyList(),
    val groups: List<GroupRecord> = emptyList(),
    /** The call log, newest first. */
    val callLog: List<CallLogRecord> = emptyList(),
    /** Changes whenever messages may have changed, so open conversations reload. */
    val messagesVersion: Long = 0,
    val connected: Boolean = false,
)

/**
 * The app's one core: the device's encrypted storage while unlocked, and its mailbox connection
 * while signed in. Every call into the core blocks; call from a background thread.
 */
class AppCore(private val context: Context) {
    val transport = HttpTransport(URL(BuildConfig.SERVER_URL))
    private val pins = PinStore(context)
    private val dir = File(context.noBackupFilesDir, "core").apply { mkdirs() }.path
    private val mailbox = Mailbox(this, endpoint(BuildConfig.SERVER_URL, "mailbox"))
    private val relays = Relays(this, endpoint(BuildConfig.SERVER_URL, "relay"))
    /**
     * Held while the core seals a call's records and they are handed to the relay socket: a link
     * session numbers its records, and the other end opens them only in that order.
     */
    val sealing = Any()
    val calls = Calls(context, this, relays)
    val talks = Talks(context, this, relays)

    init {
        // Hours set for push-to-talk begin and end while a conversation is open, and talks' voice
        // messages expire.
        Executors.newSingleThreadScheduledExecutor().scheduleWithFixedDelay({
            updateTalkListener()
            expireVoice()
        }, 1, 1, TimeUnit.MINUTES)
        // The network back (a call dropped, or the mailbox waits to reconnect): at once, not after
        // the pause.
        context.getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (device == null) return
                    mailbox.networkBack()
                    relays.sync()
                }
            },
        )
    }
    /** Uploads and downloads of files at the server (protocol §18), one after another. */
    private val transfers = Executors.newSingleThreadExecutor()
    private val state = MutableStateFlow(CoreState(if (deviceExists(dir) && pins.load() != null) Phase.Locked else Phase.NoPin))
    private val events = MutableSharedFlow<CoreEvent>(extraBufferCapacity = 64)
    val states: StateFlow<CoreState> = state.asStateFlow()
    val eventFlow: SharedFlow<CoreEvent> = events.asSharedFlow()

    @Volatile
    var device: CoreDevice? = null
        private set

    /** Whether the app is on screen; when it is not, new messages raise a notification. */
    @Volatile
    var visible = false
        set(value) {
            field = value
            updateTalkListener()
        }

    /** The contact whose conversation is open, if one is. */
    @Volatile
    var openChat: Long? = null
        set(value) {
            field = value
            updateTalkListener()
        }

    /**
     * Tells the core whose push-to-talk plays now (protocol §17.3): the contact whose conversation is
     * on screen, unless a call is on or the user turned push-to-talk off for the time.
     */
    fun updateTalkListener() {
        val device = device ?: return
        val on = runCatching { talkOn(device.talkSettings()) }.getOrDefault(false)
        val listening = openChat.takeIf { visible && on && calls.states.value == null }
        runCatching { device.setTalkListener(listening) }
    }

    fun createPin(pin: String) {
        // Left by storage whose record is gone: unreadable, so start again.
        File(dir).listFiles()?.forEach { it.delete() }
        val created = createDevice(dir, pin)
        pins.save(created.pinRecord)
        opened(created.device)
    }

    fun unlock(pin: String) {
        val record = pins.load() ?: throw IllegalStateException("no PIN record")
        opened(unlockDevice(dir, record, pin))
    }

    fun lock() {
        calls.stop()
        talks.stop()
        mailbox.stop()
        relays.stopAll()
        MailboxService.stop(context)
        device?.close()
        device = null
        state.value = CoreState(Phase.Locked)
    }

    fun register(name: String, password: String) {
        requireDevice().register(transport, BuildConfig.SERVER_NAME, name, password)
        refresh()
    }

    /** True if another device was signed out. */
    fun signIn(name: String, password: String): Boolean {
        val replaced = requireDevice().signIn(transport, BuildConfig.SERVER_NAME, name, password)
        refresh()
        return replaced
    }

    fun signOut() {
        calls.stop()
        talks.stop()
        mailbox.stop()
        relays.stopAll()
        MailboxService.stop(context)
        requireDevice().signOut(transport)
        refresh()
    }

    /** Reads what the screens show, and starts or stops the mailbox to match. */
    fun refresh() {
        val device = device ?: return
        val address = device.address()
        state.update {
            it.copy(
                phase = if (address == null) Phase.SignedOut else Phase.SignedIn,
                address = address,
                contacts = if (address == null) emptyList() else device.contacts(),
                requests = if (address == null) emptyList() else device.requests(),
                groups = if (address == null) emptyList() else device.groups(),
                callLog = if (address == null) emptyList() else device.callLog(),
                messagesVersion = it.messagesVersion + 1,
            )
        }
        if (address == null) {
            mailbox.stop()
            relays.stopAll()
        } else {
            mailbox.start()
            MailboxService.start(context)
            relays.sync()
        }
    }

    private fun refreshCallLog() {
        val device = device ?: return
        runCatching { device.callLog() }.getOrNull()?.let { log -> state.update { it.copy(callLog = log) } }
    }

    fun messages(contact: Long): List<MessageRecord> = device?.messages(contact) ?: emptyList()

    fun groupMessages(group: Long): List<GroupMessageRecord> = device?.groupMessages(group) ?: emptyList()

    internal fun onConnected(connected: Boolean) {
        state.update { it.copy(connected = connected) }
        if (connected) {
            relays.sync()
            transferFiles()
        }
    }

    /** Carries the uploads and downloads waiting, off the caller's thread. */
    fun transferFiles() = transfers.execute {
        val device = device ?: return@execute
        val arrived = runCatching { device.transferFiles(transport) }.getOrNull() ?: return@execute
        if (arrived.isNotEmpty()) onEvents(arrived)
        refresh()
    }

    internal fun onEvents(incoming: List<CoreEvent>) {
        // A call's events (audio among them, 50 a second) go to the call, not to the screens; those
        // that start or end one change the call log.
        val logged = incoming.any {
            it is CoreEvent.CallRinging || it is CoreEvent.GroupCallRinging || it is CoreEvent.CallEnded
        }
        val list = calls.take(talks.take(incoming))
        if (logged && list.isEmpty()) refreshCallLog()
        if (list.any { it is CoreEvent.SessionEnded }) {
            // Signed in elsewhere: this device's account is over.
            runCatching { signOut() }
            return
        }
        if (list.isNotEmpty()) refresh()
        if (list.any { it is CoreEvent.RelayWanted }) relays.sync()
        if (list.any { it is CoreEvent.FilesWaiting }) transferFiles()
        val noticed = incoming.any {
            it is CoreEvent.MessageReceived || it is CoreEvent.RequestReceived ||
                it is CoreEvent.GroupMessageReceived || it is CoreEvent.GroupJoined ||
                it is CoreEvent.CallRinging || it is CoreEvent.CallMissed
        }
        if (!visible && noticed) {
            MailboxService.channels(context)
            val notification = MailboxService.notification(
                context,
                MailboxService.CHANNEL_MESSAGES,
                context.getString(R.string.new_message_notification),
            )
            runCatching {
                context.getSystemService(android.app.NotificationManager::class.java)
                    .notify(MailboxService.MESSAGE_ID, notification)
            }
        }
        list.forEach { events.tryEmit(it) }
    }

    private fun opened(device: CoreDevice) {
        this.device = device
        refresh()
        updateTalkListener()
        expireVoice()
    }

    /** Deletes talks' voice messages played a quarter of an hour ago (protocol §17.3). */
    private fun expireVoice() {
        val device = device ?: return
        if (runCatching { device.expireVoice() }.getOrDefault(false)) refresh()
    }

    private fun requireDevice() = device ?: throw IllegalStateException("locked")

    private companion object {
        /** An endpoint next to the account endpoint, over WebSocket: mailbox or relay. */
        fun endpoint(accountUrl: String, name: String): String =
            accountUrl.replace("/v1/account", "/v1/$name").replaceFirst("http", "ws")
    }
}

/** Whether push-to-talk is on now under [settings]: not turned off for the time, and within its hours. */
fun talkOn(settings: TalkSettings, now: LocalTime = LocalTime.now()): Boolean {
    if (System.currentTimeMillis() < settings.offUntil) return false
    val from = settings.fromMinute?.toInt() ?: return true
    val to = settings.toMinute?.toInt() ?: return true
    val minute = now.hour * 60 + now.minute
    return when {
        from == to -> true
        from < to -> minute in from until to
        // Across midnight.
        else -> minute >= from || minute < to
    }
}
