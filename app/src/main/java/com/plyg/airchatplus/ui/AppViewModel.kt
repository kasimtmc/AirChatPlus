package com.plyg.airchatplus.ui

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.plyg.airchatplus.AirChatPlusApp
import com.plyg.airchatplus.CoreState
import com.plyg.airchatplus.R
import com.plyg.airchatplus.core.CoreException
import com.plyg.airchatplus.core.MessageRecord
import com.plyg.airchatplus.core.minPasswordChars
import com.plyg.airchatplus.core.minPinLength
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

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
)

class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val core = (application as AirChatPlusApp).core
    val coreState: StateFlow<CoreState> = core.states
    private val ui = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = ui.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            core.states.collect { reloadChat() }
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
        else -> Message(R.string.error_other)
    }
}
