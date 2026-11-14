package com.plyg.airchatplus.account

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.plyg.airchatplus.BuildConfig
import com.plyg.airchatplus.R
import com.plyg.airchatplus.core.AccountException
import com.plyg.airchatplus.core.StoredSession
import com.plyg.airchatplus.core.minPasswordChars
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import com.plyg.airchatplus.core.register as registerAccount
import com.plyg.airchatplus.core.signIn as signInAccount
import com.plyg.airchatplus.core.signOut as signOutAccount

/** A message for the user: a string resource and its one number, if any. */
data class Message(@param:StringRes val id: Int, val arg: Int? = null)

data class AccountUi(
    /** False until the stored session has been read. */
    val loaded: Boolean = false,
    /** `name@server` while signed in. */
    val signedInAs: String? = null,
    /** The sign in gave the account a new key (A-5), signing out any other device. */
    val replaced: Boolean = false,
    val busy: Boolean = false,
    val error: Message? = null,
)

class AccountViewModel(application: Application) : AndroidViewModel(application) {
    private val store = SessionStore(application)
    private val transport = HttpTransport(URL(BuildConfig.SERVER_URL))
    private val ui = MutableStateFlow(AccountUi())
    val state: StateFlow<AccountUi> = ui.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            val session = store.load()
            ui.update { it.copy(loaded = true, signedInAs = session?.let(::address)) }
            session?.wipe()
        }
    }

    fun register(name: String, password: String, again: String) {
        if (password != again) {
            ui.update { it.copy(error = Message(R.string.error_passwords_differ)) }
            return
        }
        act { keep(registerAccount(transport, BuildConfig.SERVER_NAME, name, password), replaced = false) }
    }

    fun signIn(name: String, password: String) = act {
        val signedIn = signInAccount(transport, BuildConfig.SERVER_NAME, name, password)
        keep(signedIn.session, signedIn.replaced)
    }

    fun signOut() = act {
        val session = store.load()
        // Without its token and key a session is of no use to anyone, so the device forgets it
        // whatever the server answers.
        store.clear()
        ui.update { AccountUi(loaded = true, busy = true) }
        try {
            session?.let { signOutAccount(transport, it) }
        } catch (_: AccountException) {
        } finally {
            session?.wipe()
        }
    }

    private fun keep(session: StoredSession, replaced: Boolean) {
        try {
            store.save(session)
        } finally {
            session.wipe()
        }
        ui.update { it.copy(signedInAs = address(session), replaced = replaced) }
    }

    /** Runs a slow, blocking call into the core off the main thread, showing progress and errors. */
    private fun act(block: () -> Unit) {
        if (ui.value.busy) return
        ui.update { it.copy(busy = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            val error = try {
                block()
                null
            } catch (e: AccountException) {
                message(e)
            }
            ui.update { it.copy(busy = false, error = error) }
        }
    }

    private fun message(e: AccountException): Message = when (e) {
        is AccountException.InvalidName -> Message(R.string.error_invalid_name)
        is AccountException.PasswordTooShort -> Message(R.string.error_password_short, minPasswordChars().toInt())
        is AccountException.NameTaken -> Message(R.string.error_name_taken)
        is AccountException.WrongCredentials -> Message(R.string.error_wrong_credentials)
        is AccountException.TooManyAttempts ->
            Message(R.string.error_too_many_attempts, e.retryAfterSeconds.toInt())
        is AccountException.Unreachable -> Message(R.string.error_unreachable)
        else -> Message(R.string.error_other)
    }

    private fun address(session: StoredSession) = "${session.name}@${session.server}"
}
