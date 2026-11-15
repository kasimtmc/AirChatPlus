package com.plyg.airchatplus.ui

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.plyg.airchatplus.AirChatPlusApp
import com.plyg.airchatplus.CoreState
import com.plyg.airchatplus.call.CallUi
import com.plyg.airchatplus.R
import com.plyg.airchatplus.core.CoreException
import com.plyg.airchatplus.core.GroupMessageRecord
import com.plyg.airchatplus.core.MessageRecord
import com.plyg.airchatplus.core.minPasswordChars
import com.plyg.airchatplus.core.minPinLength
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

private const val MAX_FILE_BYTES = 64 shl 20

/** A message for the user: a string resource and its one number, if any. */
data class Message(@param:StringRes val id: Int, val arg: Int? = null)

data class UiState(
    val busy: Boolean = false,
    val error: Message? = null,
    /** The sign in signed out another device. */
    val replaced: Boolean = false,
    /** The contact whose conversation is open, and its messages. */
    val chat: Long? = null,
    val messages: List<MessageRecord> = emptyList(),
    /** The group whose conversation is open, and its messages. */
    val group: Long? = null,
    val groupMessages: List<GroupMessageRecord> = emptyList(),
)

class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val core = (application as AirChatPlusApp).core
    val coreState: StateFlow<CoreState> = core.states
    private val ui = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = ui.asStateFlow()
    val call: StateFlow<CallUi?> = core.calls.states

    init {
        viewModelScope.launch(Dispatchers.IO) {
            core.states.collect {
                reloadChat()
                reloadGroup()
            }
        }
    }

    fun createPin(pin: String, again: String) {
        if (pin != again) return fail(Message(R.string.error_pins_differ))
        if (pin.length < minPinLength().toInt()) return fail(Message(R.string.error_pin_short, minPinLength().toInt()))
        act { core.createPin(pin) }
    }

    fun unlock(pin: String) = act { core.unlock(pin) }

    fun lock() = act {
        ui.update { UiState() }
        core.lock()
    }

    fun register(name: String, password: String, again: String) {
        if (password != again) return fail(Message(R.string.error_passwords_differ))
        act { core.register(name, password) }
    }

    fun signIn(name: String, password: String) = act {
        val replaced = core.signIn(name, password)
        ui.update { it.copy(replaced = replaced) }
    }

    fun signOut() = act {
        ui.update { UiState() }
        core.signOut()
    }

    fun addContact(address: String) = act {
        core.device?.addContact(core.transport, address)
        core.refresh()
    }

    fun accept(request: Long) = act {
        core.device?.acceptRequest(core.transport, request)
        core.refresh()
    }

    fun decline(request: Long) = act {
        core.device?.declineRequest(request)
        core.refresh()
    }

    fun setBlocked(contact: Long, blocked: Boolean) = act {
        val device = core.device ?: return@act
        if (blocked) device.block(core.transport, contact) else device.unblock(core.transport, contact)
        core.refresh()
    }

    fun openChat(contact: Long) {
        ui.update { it.copy(chat = contact, messages = emptyList(), error = null) }
        viewModelScope.launch(Dispatchers.IO) { reloadChat() }
    }

    fun closeChat() = ui.update { it.copy(chat = null, messages = emptyList(), error = null) }

    fun send(text: String) {
        val contact = ui.value.chat ?: return
        act {
            core.device?.sendText(core.transport, contact, text)
            reloadChat()
        }
    }

    /** Sends the file at `uri` to the open conversation (at most 64 MiB). */
    fun sendFile(uri: Uri) {
        val contact = ui.value.chat ?: return
        act {
            val (name, mime, bytes) = readFile(uri) ?: return@act
            try {
                core.device?.sendFile(core.transport, contact, bytes, mime, name)
            } finally {
                bytes.fill(0)
            }
            core.refresh()
            core.transferFiles()
        }
    }

    /** Sends the file at `uri` to the open group (at most 64 MiB). */
    fun sendGroupFile(uri: Uri) {
        val group = ui.value.group ?: return
        act {
            val (name, mime, bytes) = readFile(uri) ?: return@act
            try {
                core.device?.sendGroupFile(core.transport, group, bytes, mime, name)
            } finally {
                bytes.fill(0)
            }
            core.refresh()
            core.transferFiles()
        }
    }

    /** Writes a group file where the user chose. */
    fun saveGroupFile(message: Long, uri: Uri) = act {
        val bytes = core.device?.readGroupFile(message) ?: return@act
        try {
            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
        } finally {
            bytes.fill(0)
        }
    }

    /** A picked file's name, type and bytes, at most 64 MiB. */
    private fun readFile(uri: Uri): Triple<String, String, ByteArray>? {
        val resolver = getApplication<Application>().contentResolver
        val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        } ?: "file"
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val bytes = resolver.openInputStream(uri)?.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                out.write(buffer, 0, read)
                if (out.size() > MAX_FILE_BYTES) throw CoreException.InvalidMessage()
            }
            out.toByteArray()
        } ?: return null
        return Triple(name.take(255), mime, bytes)
    }

    /** Writes a received file where the user chose; only then is it in clear outside the app. */
    fun saveFile(message: Long, uri: Uri) = act {
        val bytes = core.device?.readFile(message) ?: return@act
        try {
            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
        } finally {
            bytes.fill(0)
        }
    }

    /** Calls the open conversation's contact (the permissions are granted by then). */
    fun call(video: Boolean) {
        val contact = ui.value.chat ?: return
        core.calls.start(contact, video)
    }

    /** Calls the open group (the permissions are granted by then). */
    fun callGroup(video: Boolean) {
        val group = ui.value.group ?: return
        core.calls.startGroup(group, video)
    }

    fun setMemberView(member: Long, texture: android.graphics.SurfaceTexture?) = core.calls.setMemberView(member, texture)

    fun setCamera(on: Boolean) = core.calls.setCamera(on)

    fun switchCamera() = core.calls.switchCamera()

    fun setPreview(texture: android.graphics.SurfaceTexture?) = core.calls.setPreview(texture)

    fun setRemoteView(texture: android.graphics.SurfaceTexture?) = core.calls.setRemoteView(texture)

    fun answer() = core.calls.answer()

    fun hangUp() = core.calls.hangUp()

    fun setSpeaker(on: Boolean) = core.calls.setSpeaker(on)

    fun createGroup(name: String, contacts: List<Long>) = act {
        core.device?.createGroup(core.transport, name.trim(), contacts)
        core.refresh()
    }

    fun openGroup(group: Long) {
        ui.update { it.copy(group = group, groupMessages = emptyList(), error = null) }
        viewModelScope.launch(Dispatchers.IO) { reloadGroup() }
    }

    fun closeGroup() = ui.update { it.copy(group = null, groupMessages = emptyList(), error = null) }

    fun sendToGroup(text: String) {
        val group = ui.value.group ?: return
        act {
            core.device?.sendGroupText(core.transport, group, text)
            reloadGroup()
        }
    }

    fun addToGroup(contact: Long) {
        val group = ui.value.group ?: return
        act {
            core.device?.addToGroup(core.transport, group, contact)
            core.refresh()
        }
    }

    fun removeFromGroup(address: String) {
        val group = ui.value.group ?: return
        act {
            core.device?.removeFromGroup(core.transport, group, address)
            core.refresh()
        }
    }

    fun setAdmin(address: String, admin: Boolean) {
        val group = ui.value.group ?: return
        act {
            core.device?.setAdmin(core.transport, group, address, admin)
            core.refresh()
        }
    }

    fun deleteGroup() {
        val group = ui.value.group ?: return
        act {
            core.device?.deleteGroup(core.transport, group)
            ui.update { it.copy(group = null, groupMessages = emptyList()) }
            core.refresh()
        }
    }

    fun leaveGroup() {
        val group = ui.value.group ?: return
        act {
            core.device?.leaveGroup(core.transport, group)
            core.refresh()
        }
    }

    private fun reloadGroup() {
        val group = ui.value.group ?: return
        val messages = runCatching { core.groupMessages(group) }.getOrDefault(emptyList())
        ui.update { if (it.group == group) it.copy(groupMessages = messages) else it }
    }

    private fun reloadChat() {
        val contact = ui.value.chat ?: return
        val messages = runCatching { core.messages(contact) }.getOrDefault(emptyList())
        ui.update { if (it.chat == contact) it.copy(messages = messages) else it }
    }

    private fun fail(message: Message) = ui.update { it.copy(error = message) }

    /** Runs a blocking call into the core off the main thread, showing progress and errors. */
    private fun act(block: () -> Unit) {
        if (ui.value.busy) return
        ui.update { it.copy(busy = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            val error = try {
                block()
                null
            } catch (e: CoreException) {
                message(e)
            } catch (_: Exception) {
                Message(R.string.error_other)
            }
            ui.update { it.copy(busy = false, error = error) }
        }
    }

    private fun message(e: CoreException): Message = when (e) {
        is CoreException.WrongPin -> Message(R.string.error_wrong_pin)
        is CoreException.PinTooShort -> Message(R.string.error_pin_short, minPinLength().toInt())
        is CoreException.InvalidName -> Message(R.string.error_invalid_name)
        is CoreException.PasswordTooShort -> Message(R.string.error_password_short, minPasswordChars().toInt())
        is CoreException.NameTaken -> Message(R.string.error_name_taken)
        is CoreException.WrongCredentials -> Message(R.string.error_wrong_credentials)
        is CoreException.TooManyAttempts -> Message(R.string.error_too_many_attempts, e.retryAfterSeconds.toInt())
        is CoreException.Unreachable -> Message(R.string.error_unreachable)
        is CoreException.InvalidAddress -> Message(R.string.error_invalid_address)
        is CoreException.OtherServer -> Message(R.string.error_other_server)
        is CoreException.AlreadyContact -> Message(R.string.error_already_contact)
        is CoreException.NoSuch -> Message(R.string.error_no_such)
        is CoreException.InvalidMessage -> Message(R.string.error_invalid_message)
        is CoreException.Blocked -> Message(R.string.error_blocked)
        is CoreException.NotAdmin -> Message(R.string.error_not_admin)
        is CoreException.GroupSize -> Message(R.string.error_group_size)
        is CoreException.Busy -> Message(R.string.error_busy)
        else -> Message(R.string.error_other)
    }
}
