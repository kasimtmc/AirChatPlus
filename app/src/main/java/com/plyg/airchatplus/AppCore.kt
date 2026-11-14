package com.plyg.airchatplus

import android.content.Context
import com.plyg.airchatplus.account.HttpTransport
import com.plyg.airchatplus.account.PinStore
import com.plyg.airchatplus.core.ContactRecord
import com.plyg.airchatplus.core.CoreDevice
import com.plyg.airchatplus.core.CoreEvent
import com.plyg.airchatplus.core.MessageRecord
import com.plyg.airchatplus.core.RequestRecord
import com.plyg.airchatplus.core.createDevice
import com.plyg.airchatplus.core.deviceExists
import com.plyg.airchatplus.core.unlockDevice
import com.plyg.airchatplus.mailbox.Mailbox
import com.plyg.airchatplus.mailbox.MailboxService
import java.io.File
import java.net.URL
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
    private val mailbox = Mailbox(this, mailboxUrl(BuildConfig.SERVER_URL))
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
        mailbox.stop()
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
        mailbox.stop()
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
                messagesVersion = it.messagesVersion + 1,
            )
        }
        if (address == null) {
            mailbox.stop()
        } else {
            mailbox.start()
            MailboxService.start(context)
        }
    }

    fun messages(contact: Long): List<MessageRecord> = device?.messages(contact) ?: emptyList()

    internal fun onConnected(connected: Boolean) = state.update { it.copy(connected = connected) }

    internal fun onEvents(list: List<CoreEvent>) {
        if (list.any { it is CoreEvent.SessionEnded }) {
            // Signed in elsewhere: this device's account is over.
            runCatching { signOut() }
            return
        }
        if (list.isNotEmpty()) refresh()
        if (!visible && list.any { it is CoreEvent.MessageReceived || it is CoreEvent.RequestReceived }) {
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
    }

    private fun requireDevice() = device ?: throw IllegalStateException("locked")

    private companion object {
        /** The mailbox endpoint next to the account endpoint, over WebSocket. */
        fun mailboxUrl(accountUrl: String): String =
            accountUrl.replace("/v1/account", "/v1/mailbox").replaceFirst("http", "ws")
    }
}
