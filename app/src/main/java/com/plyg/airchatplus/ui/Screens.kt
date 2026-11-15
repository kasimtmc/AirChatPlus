package com.plyg.airchatplus.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TimePicker
import androidx.compose.material3.rememberTimePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import android.Manifest
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.text.format.DateUtils
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import com.plyg.airchatplus.call.CallPhase
import com.plyg.airchatplus.call.CallUi
import com.plyg.airchatplus.call.TalkPhase
import com.plyg.airchatplus.call.Talks
import com.plyg.airchatplus.core.CallEndReason
import com.plyg.airchatplus.core.CallKind
import com.plyg.airchatplus.core.Camera
import com.plyg.airchat.video.VideoTextureView
import android.graphics.SurfaceTexture
import android.view.TextureView
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.delay
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.plyg.airchatplus.Phase
import com.plyg.airchatplus.R
import com.plyg.airchatplus.core.ContactRecord
import com.plyg.airchatplus.core.GroupRecord
import com.plyg.airchatplus.core.minPasswordChars
import com.plyg.airchatplus.core.minPinLength

@Composable
fun AppScreen(model: AppViewModel = viewModel()) {
    val core by model.coreState.collectAsStateWithLifecycle()
    val ui by model.state.collectAsStateWithLifecycle()
    val call by model.call.collectAsStateWithLifecycle()
    // Kept here, so a conversation opened from the calls comes back to them.
    var tab by rememberSaveable { mutableIntStateOf(0) }
    when {
        call != null && core.phase == Phase.SignedIn -> call?.let { CallScreen(it, core.contacts, core.groups, model) }
        core.phase == Phase.NoPin || core.phase == Phase.Locked -> Page { PinScreen(core.phase == Phase.NoPin, ui, model) }
        core.phase == Phase.SignedOut -> Page { AccountScreen(ui, model) }
        ui.chat != null -> core.contacts.firstOrNull { it.id == ui.chat }?.let { ChatScreen(it, ui, model) }
        // A group deleted while open is gone from the list: back to the home screen then.
        ui.group != null && core.groups.any { it.id == ui.group } ->
            GroupScreen(core.groups.first { it.id == ui.group }, core.contacts, ui, model)
        else -> Page { HomeScreen(core, ui, model, tab) { tab = it } }
    }
}

@Composable
private fun Page(content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = content,
    )
}

@Composable
private fun Status(ui: UiState) {
    if (ui.busy) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            Text(stringResource(R.string.working))
        }
    }
    ui.error?.let { error ->
        val text = if (error.arg != null) stringResource(error.id, error.arg) else stringResource(error.id)
        Text(text, color = MaterialTheme.colorScheme.error)
    }
}

@Composable
private fun PinScreen(creating: Boolean, ui: UiState, model: AppViewModel) {
    // Never in saved state, which the system may write to disk.
    var pin by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium)
    Text(stringResource(if (creating) R.string.pin_create else R.string.pin_unlock))
    SecretField(pin, { pin = it }, stringResource(R.string.pin), KeyboardType.NumberPassword)
    if (creating) {
        SecretField(again, { again = it }, stringResource(R.string.pin_again), KeyboardType.NumberPassword)
        Text(stringResource(R.string.pin_hint, minPinLength().toInt()), style = MaterialTheme.typography.bodySmall)
    }
    Button(
        onClick = {
            if (creating) model.createPin(pin, again) else model.unlock(pin)
            pin = ""
            again = ""
        },
        enabled = !ui.busy,
        modifier = Modifier.fillMaxWidth(),
    ) { Text(stringResource(if (creating) R.string.pin_set else R.string.unlock)) }
    Status(ui)
}

@Composable
private fun AccountScreen(ui: UiState, model: AppViewModel) {
    var registering by rememberSaveable { mutableStateOf(true) }
    var name by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium)
    OutlinedTextField(
        value = name,
        onValueChange = { name = it },
        label = { Text(stringResource(R.string.name)) },
        supportingText = if (registering) ({ Text(stringResource(R.string.name_hint)) }) else null,
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Ascii,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
    SecretField(password, { password = it }, stringResource(R.string.password))
    if (registering) {
        SecretField(again, { again = it }, stringResource(R.string.password_again))
        Text(stringResource(R.string.password_hint, minPasswordChars().toInt()), style = MaterialTheme.typography.bodySmall)
    }
    Button(
        onClick = {
            if (registering) model.register(name, password, again) else model.signIn(name, password)
            password = ""
            again = ""
        },
        enabled = !ui.busy,
        modifier = Modifier.fillMaxWidth(),
    ) { Text(stringResource(if (registering) R.string.register else R.string.sign_in)) }
    TextButton(onClick = { registering = !registering }, enabled = !ui.busy) {
        Text(stringResource(if (registering) R.string.have_account else R.string.no_account))
    }
    Status(ui)
}

@Composable
private fun HomeScreen(
    core: com.plyg.airchatplus.CoreState,
    ui: UiState,
    model: AppViewModel,
    tab: Int,
    onTab: (Int) -> Unit,
) {
    var adding by rememberSaveable { mutableStateOf("") }
    Text(core.address.orEmpty(), style = MaterialTheme.typography.titleLarge)
    Text(
        stringResource(if (core.connected) R.string.connected else R.string.connecting),
        style = MaterialTheme.typography.bodySmall,
    )
    if (ui.replaced) Text(stringResource(R.string.replaced))
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = model::lock, enabled = !ui.busy) { Text(stringResource(R.string.lock)) }
        OutlinedButton(onClick = model::signOut, enabled = !ui.busy) { Text(stringResource(R.string.sign_out)) }
    }
    PrimaryTabRow(selectedTabIndex = tab) {
        Tab(selected = tab == 0, onClick = { onTab(0) }, text = { Text(stringResource(R.string.tab_chats)) })
        Tab(selected = tab == 1, onClick = { onTab(1) }, text = { Text(stringResource(R.string.tab_calls)) })
        Tab(selected = tab == 2, onClick = { onTab(2) }, text = { Text(stringResource(R.string.tab_settings)) })
    }
    if (tab == 1) return CallLog(core, model)
    if (tab == 2) return TalkSettingsPanel(model)
    OutlinedTextField(
        value = adding,
        onValueChange = { adding = it },
        label = { Text(stringResource(R.string.add_contact)) },
        supportingText = { Text(stringResource(R.string.add_contact_hint)) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
        modifier = Modifier.fillMaxWidth(),
    )
    Button(
        onClick = {
            model.addContact(adding)
            adding = ""
        },
        enabled = !ui.busy && adding.isNotBlank(),
    ) { Text(stringResource(R.string.send_request)) }
    Status(ui)
    if (core.requests.isNotEmpty()) {
        Text(stringResource(R.string.requests), style = MaterialTheme.typography.titleMedium)
        core.requests.forEach { request ->
            Text(stringResource(R.string.request_from, request.address))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { model.accept(request.id) }, enabled = !ui.busy) { Text(stringResource(R.string.accept)) }
                OutlinedButton(onClick = { model.decline(request.id) }, enabled = !ui.busy) {
                    Text(stringResource(R.string.decline))
                }
            }
        }
        HorizontalDivider()
    }
    Text(stringResource(R.string.contacts), style = MaterialTheme.typography.titleMedium)
    if (core.contacts.isEmpty()) Text(stringResource(R.string.no_contacts), style = MaterialTheme.typography.bodySmall)
    core.contacts.forEach { contact ->
        Text(
            if (contact.blocked) stringResource(R.string.blocked_label, contact.address) else contact.address,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier
                .fillMaxWidth()
                .clickable { model.openChat(contact.id) }
                .padding(vertical = 12.dp),
        )
    }
    HorizontalDivider()
    Text(stringResource(R.string.groups), style = MaterialTheme.typography.titleMedium)
    if (core.groups.isEmpty()) Text(stringResource(R.string.no_groups), style = MaterialTheme.typography.bodySmall)
    core.groups.forEach { group ->
        Text(
            if (group.gone) stringResource(R.string.group_gone, group.name) else group.name,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier
                .fillMaxWidth()
                .clickable { model.openGroup(group.id) }
                .padding(vertical = 12.dp),
        )
    }
    NewGroup(core.contacts.filter { !it.blocked }, ui, model)
}

/**
 * When push-to-talk plays live (protocol §17.3): it can be turned off for a while or for good, and
 * kept to some hours of the day. It holds for every conversation.
 */
@Composable
private fun TalkSettingsPanel(model: AppViewModel) {
    LaunchedEffect(Unit) { model.loadTalkSettings() }
    val settings by model.talkSettings.collectAsStateWithLifecycle()
    val current = settings ?: return
    val context = LocalContext.current
    Text(stringResource(R.string.push_to_talk), style = MaterialTheme.typography.titleMedium)
    Text(stringResource(R.string.talk_settings_hint), style = MaterialTheme.typography.bodySmall)
    val now = System.currentTimeMillis()
    Text(
        when {
            current.offUntil == Long.MAX_VALUE -> stringResource(R.string.talk_off_for_good)
            current.offUntil > now -> stringResource(
                R.string.talk_off_until,
                DateUtils.formatDateTime(
                    context,
                    current.offUntil,
                    DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH,
                ),
            )
            else -> stringResource(R.string.talk_on_now)
        },
        style = MaterialTheme.typography.bodyLarge,
    )
    Text(stringResource(R.string.talk_turn_off_for), style = MaterialTheme.typography.titleSmall)
    val hour = 3_600_000L
    val choices = listOf(
        R.string.talk_do_not_turn_off to 0L,
        R.string.talk_1_hour to hour,
        R.string.talk_6_hours to 6 * hour,
        R.string.talk_1_day to 24 * hour,
        R.string.talk_1_week to 7 * 24 * hour,
        R.string.talk_for_good to Long.MAX_VALUE,
    )
    for (row in choices.chunked(3)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((label, millis) in row) {
                OutlinedButton(onClick = { model.setTalkOff(millis) }) { Text(stringResource(label)) }
            }
        }
    }
    val from = current.fromMinute?.toInt()
    val to = current.toMinute?.toInt()
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.talk_hours), modifier = Modifier.weight(1f))
        Switch(
            checked = from != null && to != null,
            onCheckedChange = { on -> if (on) model.setTalkHours(9 * 60, 22 * 60) else model.setTalkHours(null, null) },
        )
    }
    if (from != null && to != null) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TimeButton(R.string.talk_from, from) { model.setTalkHours(it, to) }
            TimeButton(R.string.talk_to, to) { model.setTalkHours(from, it) }
        }
    }
}

/** A time of day, as minutes, picked in a dialog. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TimeButton(label: Int, minute: Int, onPick: (Int) -> Unit) {
    var open by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { open = true }) {
        Text(stringResource(label) + " " + "%02d:%02d".format(minute / 60, minute % 60))
    }
    if (open) {
        val state = rememberTimePickerState(minute / 60, minute % 60, is24Hour = true)
        AlertDialog(
            onDismissRequest = { open = false },
            confirmButton = {
                TextButton(onClick = {
                    open = false
                    onPick(state.hour * 60 + state.minute)
                }) { Text(stringResource(R.string.ok)) }
            },
            dismissButton = { TextButton(onClick = { open = false }) { Text(stringResource(R.string.cancel)) } },
            text = { TimePicker(state) },
        )
    }
}

/** Calls placed, taken and missed, newest first; one opens its conversation. */
@Composable
private fun CallLog(core: com.plyg.airchatplus.CoreState, model: AppViewModel) {
    val context = LocalContext.current
    if (core.callLog.isEmpty()) Text(stringResource(R.string.no_calls), style = MaterialTheme.typography.bodySmall)
    core.callLog.forEach { call ->
        val (icon, color, label) = when (call.kind) {
            CallKind.OUTGOING -> Triple(R.drawable.ic_call_made, OUTGOING_COLOR, R.string.call_outgoing)
            CallKind.INCOMING -> Triple(R.drawable.ic_call_received, INCOMING_COLOR, R.string.call_incoming)
            CallKind.MISSED -> Triple(R.drawable.ic_call_missed, MaterialTheme.colorScheme.error, R.string.call_missed)
        }
        val contact = call.contact?.let { id -> core.contacts.firstOrNull { it.id == id } }
        val group = call.group?.let { id -> core.groups.firstOrNull { it.id == id } }
        val time = DateUtils.formatDateTime(
            context,
            call.startedAt,
            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH,
        )
        val seconds = call.durationMs / 1000
        val duration = if (seconds > 0) " · %d:%02d".format(seconds / 60, seconds % 60) else ""
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .clickable {
                    contact?.let { model.openChat(it.id) }
                    group?.let { model.openGroup(it.id) }
                }
                .padding(vertical = 8.dp),
        ) {
            Icon(painterResource(icon), contentDescription = stringResource(label), tint = color)
            Column(Modifier.weight(1f)) {
                Text(
                    contact?.address ?: group?.name.orEmpty(),
                    style = MaterialTheme.typography.bodyLarge,
                    color = if (call.kind == CallKind.MISSED) color else Color.Unspecified,
                )
                Text("${stringResource(label)} · $time$duration", style = MaterialTheme.typography.bodySmall)
            }
            if (call.video) {
                Icon(
                    painterResource(R.drawable.ic_videocam),
                    contentDescription = stringResource(R.string.video_call_label),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private val OUTGOING_COLOR = Color(0xFF1E88E5)
private val INCOMING_COLOR = Color(0xFF43A047)

@Composable
private fun NewGroup(contacts: List<ContactRecord>, ui: UiState, model: AppViewModel) {
    var name by rememberSaveable { mutableStateOf("") }
    var chosen by rememberSaveable { mutableStateOf(listOf<Long>()) }
    if (contacts.isEmpty()) return
    Text(stringResource(R.string.new_group), style = MaterialTheme.typography.titleSmall)
    OutlinedTextField(
        value = name,
        onValueChange = { name = it.take(64) },
        label = { Text(stringResource(R.string.group_name)) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    contacts.forEach { contact ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(
                checked = contact.id in chosen,
                onCheckedChange = { on -> chosen = if (on) chosen + contact.id else chosen - contact.id },
            )
            Text(contact.address)
        }
    }
    Button(
        onClick = {
            model.createGroup(name, chosen)
            name = ""
            chosen = emptyList()
        },
        enabled = !ui.busy && name.isNotBlank() && chosen.isNotEmpty(),
    ) { Text(stringResource(R.string.create_group)) }
}

@Composable
private fun GroupScreen(group: GroupRecord, contacts: List<ContactRecord>, ui: UiState, model: AppViewModel) {
    BackHandler(onBack = model::closeGroup)
    var text by remember { mutableStateOf("") }
    var showMembers by rememberSaveable { mutableStateOf(false) }
    val list = rememberLazyListState()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(model::sendGroupFile)
    }
    var saving by remember { mutableStateOf<Long?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val message = saving
        if (uri != null && message != null) model.saveGroupFile(message, uri)
        saving = null
    }
    val admin = group.members.any { it.me && it.admin }
    LaunchedEffect(ui.groupMessages.size) {
        if (ui.groupMessages.isNotEmpty()) list.animateScrollToItem(ui.groupMessages.size - 1)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .imePadding()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = model::closeGroup) { Text(stringResource(R.string.back)) }
            Text(group.name, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            if (!group.gone) {
                TextButton(onClick = { showMembers = !showMembers }) { Text(stringResource(R.string.members)) }
                TextButton(onClick = model::leaveGroup, enabled = !ui.busy) { Text(stringResource(R.string.leave)) }
            }
        }
        if (!group.gone) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CallButton(enabled = !ui.busy, video = false, onCall = { model.callGroup(false) })
                CallButton(enabled = !ui.busy, video = true, onCall = { model.callGroup(true) })
            }
        }
        if (group.gone) Text(stringResource(R.string.group_ended), style = MaterialTheme.typography.bodySmall)
        if (showMembers && !group.gone) {
            group.members.forEach { member ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val label = when {
                        member.me -> stringResource(R.string.you_label, member.address)
                        member.admin -> stringResource(R.string.admin_label, member.address)
                        else -> member.address
                    }
                    Text(label, modifier = Modifier.weight(1f))
                    if (admin && !member.me) {
                        TextButton(onClick = { model.setAdmin(member.address, !member.admin) }, enabled = !ui.busy) {
                            Text(stringResource(if (member.admin) R.string.unmake_admin else R.string.make_admin))
                        }
                        TextButton(onClick = { model.removeFromGroup(member.address) }, enabled = !ui.busy) {
                            Text(stringResource(R.string.remove))
                        }
                    }
                }
            }
            if (admin) {
                contacts
                    .filter { contact -> !contact.blocked && group.members.none { it.address == contact.address } }
                    .forEach { contact ->
                        TextButton(onClick = { model.addToGroup(contact.id) }, enabled = !ui.busy) {
                            Text(stringResource(R.string.add_to_group, contact.address))
                        }
                    }
                var confirming by remember { mutableStateOf(false) }
                if (!confirming) {
                    TextButton(onClick = { confirming = true }, enabled = !ui.busy) {
                        Text(stringResource(R.string.delete_group), color = MaterialTheme.colorScheme.error)
                    }
                } else {
                    Text(stringResource(R.string.delete_group_confirm), style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = model::deleteGroup, enabled = !ui.busy) { Text(stringResource(R.string.delete_group)) }
                        OutlinedButton(onClick = { confirming = false }) { Text(stringResource(R.string.cancel)) }
                    }
                }
            }
            HorizontalDivider()
        }
        LazyColumn(state = list, modifier = Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(ui.groupMessages, key = { it.id }) { message ->
                if (message.left) {
                    Text(
                        stringResource(R.string.member_left, message.sender),
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    return@items
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = if (message.outgoing) Arrangement.End else Arrangement.Start,
                ) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = if (message.outgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                            if (!message.outgoing) Text(message.sender, style = MaterialTheme.typography.labelSmall)
                            val file = message.file
                            if (file == null) {
                                Text(message.text)
                            } else {
                                Text(file.name)
                                Text(stringResource(R.string.file_size, file.size.toLong() / 1024 + 1), style = MaterialTheme.typography.labelSmall)
                                val whole = file.stored >= file.size
                                when {
                                    !message.outgoing && whole -> TextButton(onClick = {
                                        saving = message.id
                                        save.launch(file.name)
                                    }) { Text(stringResource(R.string.save)) }
                                    !message.outgoing && message.failed ->
                                        Text(stringResource(R.string.no_longer_available), style = MaterialTheme.typography.labelSmall)
                                    !message.outgoing ->
                                        Text(stringResource(R.string.receiving), style = MaterialTheme.typography.labelSmall)
                                }
                            }
                            if (message.outgoing) {
                                Text(
                                    if (message.receivedBy.isEmpty()) {
                                        stringResource(R.string.sending)
                                    } else {
                                        stringResource(R.string.received_by, message.receivedBy.joinToString(", "))
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                        }
                    }
                }
            }
        }
        Status(ui)
        if (!group.gone) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !ui.busy) {
                    Text(stringResource(R.string.attach))
                }
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    placeholder = { Text(stringResource(R.string.message)) },
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = {
                        model.sendToGroup(text)
                        text = ""
                    },
                    enabled = !ui.busy && text.isNotBlank(),
                ) { Text(stringResource(R.string.send)) }
            }
        }
    }
}

@Composable
private fun ChatScreen(contact: ContactRecord, ui: UiState, model: AppViewModel) {
    BackHandler(onBack = model::closeChat)
    var text by remember { mutableStateOf("") }
    val talk by model.talk.collectAsStateWithLifecycle()
    val playing by model.playing.collectAsStateWithLifecycle()
    val list = rememberLazyListState()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(model::sendFile)
    }
    var saving by remember { mutableStateOf<Long?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val message = saving
        if (uri != null && message != null) model.saveFile(message, uri)
        saving = null
    }
    LaunchedEffect(ui.messages.size) {
        if (ui.messages.isNotEmpty()) list.animateScrollToItem(ui.messages.size - 1)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .imePadding()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = model::closeChat) { Text(stringResource(R.string.back)) }
            Text(contact.address, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            CallButton(enabled = !ui.busy && !contact.blocked, video = false, onCall = { model.call(false) })
            CallButton(enabled = !ui.busy && !contact.blocked, video = true, onCall = { model.call(true) })
            TextButton(onClick = { model.setBlocked(contact.id, !contact.blocked) }, enabled = !ui.busy) {
                Text(stringResource(if (contact.blocked) R.string.unblock else R.string.block))
            }
        }
        LazyColumn(state = list, modifier = Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(ui.messages, key = { it.id }) { message ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = if (message.outgoing) Arrangement.End else Arrangement.Start,
                ) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = if (message.outgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                            val file = message.file
                            // A file that came is whole once all of it is here (protocol §18).
                            val whole = file != null && file.stored >= file.size
                            val voice = file != null && file.mime.startsWith(Talks.VOICE_MIME)
                            if (file == null) {
                                Text(message.text)
                            } else if (voice) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("🎤 " + stringResource(R.string.voice_message))
                                    if (message.expired) {
                                        Text(" · " + stringResource(R.string.voice_expired), style = MaterialTheme.typography.labelSmall)
                                    } else if (message.outgoing || whole) {
                                        TextButton(onClick = { model.toggleVoice(message.id) }) {
                                            Text(stringResource(if (playing == message.id) R.string.stop else R.string.play))
                                        }
                                    }
                                }
                            } else {
                                Text(file.name)
                                Text(stringResource(R.string.file_size, file.size.toLong() / 1024 + 1), style = MaterialTheme.typography.labelSmall)
                            }
                            val status = when {
                                message.failed && !message.outgoing -> R.string.no_longer_available
                                message.failed -> R.string.not_sent
                                file != null && !message.outgoing && !whole -> R.string.receiving
                                file != null && !message.outgoing -> null
                                message.delivered -> R.string.delivered
                                else -> R.string.sending
                            }
                            status?.let { Text(stringResource(it), style = MaterialTheme.typography.labelSmall) }
                            if (file != null && !message.outgoing && whole && !voice) {
                                TextButton(onClick = {
                                    saving = message.id
                                    save.launch(file.name)
                                }) { Text(stringResource(R.string.save)) }
                            }
                        }
                    }
                }
            }
        }
        Status(ui)
        talk?.takeIf { it.contact == contact.id }?.let { current ->
            Text(
                when (current.phase) {
                    TalkPhase.Connecting -> stringResource(R.string.talk_connecting)
                    TalkPhase.Live -> stringResource(R.string.talk_live)
                    TalkPhase.Recording -> stringResource(R.string.talk_recording)
                    null -> stringResource(R.string.talk_heard, contact.address)
                },
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !ui.busy && !contact.blocked) {
                Text(stringResource(R.string.attach))
            }
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                placeholder = { Text(stringResource(R.string.message)) },
                modifier = Modifier.weight(1f),
            )
            if (text.isBlank()) {
                TalkButton(enabled = !contact.blocked, held = talk?.talking == true, onPress = model::pressTalk, onRelease = model::releaseTalk)
            } else {
                Button(
                    onClick = {
                        model.send(text)
                        text = ""
                    },
                    enabled = !ui.busy && !contact.blocked,
                ) { Text(stringResource(R.string.send)) }
            }
        }
    }
}

/** Held, it talks (protocol §17.3); the microphone is asked for first. */
@Composable
private fun TalkButton(enabled: Boolean, held: Boolean, onPress: () -> Unit, onRelease: () -> Unit) {
    val context = LocalContext.current
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    val press by rememberUpdatedState(onPress)
    val release by rememberUpdatedState(onRelease)
    Surface(
        shape = MaterialTheme.shapes.large,
        color = if (held) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondaryContainer,
        contentColor = if (held) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSecondaryContainer,
        modifier = Modifier.pointerInput(enabled) {
            if (!enabled) return@pointerInput
            detectTapGestures(onPress = {
                if (!granted(context, Manifest.permission.RECORD_AUDIO)) {
                    ask.launch(Manifest.permission.RECORD_AUDIO)
                    return@detectTapGestures
                }
                press()
                tryAwaitRelease()
                release()
            })
        },
    ) {
        Text(stringResource(R.string.hold_to_talk), modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
    }
}

/** The permissions a call needs: the microphone, and the camera for a video call. */
private fun callPermissions(video: Boolean) =
    if (video) arrayOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA) else arrayOf(Manifest.permission.RECORD_AUDIO)

private fun granted(context: android.content.Context, permission: String) =
    ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

/** Asks for the microphone (and the camera for video) first, then calls. */
@Composable
private fun CallButton(enabled: Boolean, video: Boolean, onCall: () -> Unit) {
    val context = LocalContext.current
    var refused by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        // A video call goes on without the camera; not without the microphone.
        refused = results[Manifest.permission.RECORD_AUDIO] == false
        if (!refused) onCall()
    }
    TextButton(
        onClick = {
            val missing = callPermissions(video).filter { !granted(context, it) }
            if (missing.isEmpty()) onCall() else ask.launch(missing.toTypedArray())
        },
        enabled = enabled,
    ) { Text(stringResource(if (video) R.string.video_call else R.string.call)) }
    if (refused) Text(stringResource(R.string.call_needs_microphone), color = MaterialTheme.colorScheme.error)
}

/** A [VideoTextureView] in Compose; [onTexture] hears of its texture, and of its end (null). */
@Composable
private fun VideoView(content: VideoTextureView.Content?, onTexture: (SurfaceTexture?) -> Unit, modifier: Modifier) {
    val callback by rememberUpdatedState(onTexture)
    AndroidView(
        factory = { context ->
            VideoTextureView(context).apply {
                surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                    override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) = callback(texture)

                    override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) = Unit

                    // Kept: whoever draws into it releases it once it stopped.
                    override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
                        callback(null)
                        return false
                    }

                    override fun onSurfaceTextureUpdated(texture: SurfaceTexture) = Unit
                }
            }
        },
        update = { it.content = content },
        modifier = modifier,
    )
}

@Composable
private fun CallScreen(call: CallUi, contacts: List<ContactRecord>, groups: List<GroupRecord>, model: AppViewModel) {
    val context = LocalContext.current
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        if (results[Manifest.permission.RECORD_AUDIO] == false) model.hangUp() else model.answer()
    }
    val askCamera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) model.setCamera(true)
    }
    val groupVideo = call.group != null && call.phase == CallPhase.Talking &&
        (call.camera || call.memberCameras.values.any { it != Camera.OFF })
    val videoShown = groupVideo || call.phase == CallPhase.Talking && (call.camera || call.remoteCamera == Camera.ON)
    val onAnswer = {
        val missing = callPermissions(call.video).filter { !granted(context, it) }
        if (missing.isEmpty()) model.answer() else ask.launch(missing.toTypedArray())
    }
    val onCamera = {
        if (call.camera) model.setCamera(false)
        else if (granted(context, Manifest.permission.CAMERA)) model.setCamera(true)
        else askCamera.launch(Manifest.permission.CAMERA)
    }
    Box(Modifier.fillMaxSize()) {
        if (groupVideo) {
            Column(Modifier.fillMaxSize()) {
                GroupVideo(call, model, Modifier.weight(1f).fillMaxWidth().statusBarsPadding())
                CallControls(call, contacts, groups, model, true, onAnswer, onCamera, Modifier.fillMaxWidth())
            }
        }
        if (call.group == null && call.phase == CallPhase.Talking && call.remoteCamera == Camera.ON) {
            VideoView(
                content = call.remoteFormat?.let { VideoTextureView.Content(it.width, it.height, it.rotation, fill = true) },
                onTexture = model::setRemoteView,
                modifier = Modifier.fillMaxSize(),
            )
        }
        if (call.camera && call.phase != CallPhase.Ended && call.phase != CallPhase.RingingHere) {
            VideoView(
                content = VideoTextureView.Content(9, 16, mirror = call.frontCamera),
                onTexture = model::setPreview,
                modifier = Modifier
                    .safeDrawingPadding()
                    .padding(16.dp)
                    .size(width = 108.dp, height = 192.dp)
                    .align(Alignment.TopEnd),
            )
        }
        if (!groupVideo) CallControls(call, contacts, groups, model, videoShown, onAnswer, onCamera)
    }
}

/**
 * A group call with cameras on: the pictures of the others whose cameras are on (four at most),
 * one or two above each other, three or four two by two. Portrait only: across, the controls would
 * leave the pictures no room.
 */
@Composable
private fun GroupVideo(call: CallUi, model: AppViewModel, modifier: Modifier) {
    val activity = LocalActivity.current
    DisposableEffect(activity) {
        val before = activity?.requestedOrientation
        activity?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        onDispose { if (before != null) activity.requestedOrientation = before }
    }
    val shown = call.members
        .filter { (call.memberCameras[it.member] ?: Camera.OFF) != Camera.OFF }
        .take(CallUi.MAX_GROUP_CAMERAS)
    Column(modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        for (row in shown.chunked(if (shown.size <= 2) 1 else 2)) {
            Row(Modifier.weight(1f).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (member in row) {
                    key(member.member) {
                        Box(Modifier.weight(1f).fillMaxHeight()) {
                            // Paused: the name only, until it comes back.
                            if (call.memberCameras[member.member] == Camera.ON) {
                                val format = call.memberFormats[member.member]
                                VideoView(
                                    content = format?.let { VideoTextureView.Content(it.width, it.height, it.rotation, fill = true) },
                                    onTexture = { model.setMemberView(member.member, it) },
                                    modifier = Modifier.fillMaxSize(),
                                )
                            }
                            Text(
                                member.address,
                                style = MaterialTheme.typography.labelMedium,
                                modifier = Modifier.align(Alignment.BottomStart).padding(8.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CallControls(
    call: CallUi,
    contacts: List<ContactRecord>,
    groups: List<GroupRecord>,
    model: AppViewModel,
    videoShown: Boolean,
    onAnswer: () -> Unit,
    onCamera: () -> Unit,
    modifier: Modifier = Modifier.fillMaxSize(),
) {
    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    LaunchedEffect(call.phase) {
        while (call.phase == CallPhase.Talking) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }
    val title = if (call.group != null) {
        groups.firstOrNull { it.id == call.group }?.name.orEmpty()
    } else {
        contacts.firstOrNull { it.id == call.contact }?.address.orEmpty()
    }
    Column(
        modifier = modifier
            .safeDrawingPadding()
            .padding(32.dp),
        // Over a picture the controls keep to the bottom.
        verticalArrangement = if (videoShown) {
            Arrangement.spacedBy(16.dp, Alignment.Bottom)
        } else {
            Arrangement.spacedBy(24.dp, Alignment.CenterVertically)
        },
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(title, style = MaterialTheme.typography.headlineSmall)
        val status = when (call.phase) {
            CallPhase.Calling -> stringResource(R.string.calling)
            CallPhase.RingingThere -> stringResource(R.string.ringing_there)
            CallPhase.RingingHere -> stringResource(if (call.video) R.string.incoming_video_call else R.string.incoming_call)
            CallPhase.Talking -> {
                val seconds = ((now - (call.answeredAt ?: now)) / 1000).coerceAtLeast(0)
                "%d:%02d".format(seconds / 60, seconds % 60)
            }
            CallPhase.Ended -> stringResource(
                when (call.ended) {
                    CallEndReason.NO_ANSWER -> R.string.call_no_answer
                    CallEndReason.DECLINED -> R.string.call_declined
                    CallEndReason.BUSY -> R.string.call_busy
                    CallEndReason.LOST -> R.string.call_lost
                    else -> R.string.call_ended
                },
            )
        }
        Text(status, style = MaterialTheme.typography.titleMedium)
        if (call.phase == CallPhase.Talking && call.members.isNotEmpty()) {
            Text(call.members.joinToString { it.address }, style = MaterialTheme.typography.bodyMedium)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            if (call.phase == CallPhase.RingingHere) {
                Button(onClick = onAnswer) { Text(stringResource(R.string.answer)) }
                OutlinedButton(onClick = model::hangUp) { Text(stringResource(R.string.decline)) }
            } else if (call.phase != CallPhase.Ended) {
                OutlinedButton(onClick = { model.setSpeaker(!call.speaker) }) {
                    Text(stringResource(if (call.speaker) R.string.earpiece else R.string.speaker))
                }
                Button(onClick = model::hangUp) { Text(stringResource(R.string.hang_up)) }
            }
        }
        if (call.phase != CallPhase.Ended && call.phase != CallPhase.RingingHere) {
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                // Four cameras at most in a group call.
                if (call.camera || call.group == null || call.groupCameraRoom) {
                    OutlinedButton(onClick = onCamera) {
                        Text(stringResource(if (call.camera) R.string.camera_off else R.string.camera_on))
                    }
                }
                if (call.camera) {
                    OutlinedButton(onClick = model::switchCamera) { Text(stringResource(R.string.switch_camera)) }
                }
            }
        }
    }
}

@Composable
private fun SecretField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    keyboardType: KeyboardType = KeyboardType.Password,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = keyboardType),
        modifier = Modifier.fillMaxWidth(),
    )
}
