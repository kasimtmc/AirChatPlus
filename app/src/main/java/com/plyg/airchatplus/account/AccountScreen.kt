package com.plyg.airchatplus.account

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.plyg.airchatplus.R
import com.plyg.airchatplus.core.minPasswordChars

@Composable
fun AccountScreen(model: AccountViewModel = viewModel()) {
    val ui by model.state.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium)
        when {
            !ui.loaded -> {}
            ui.signedInAs != null -> SignedIn(ui, model::signOut)
            else -> SignedOut(ui, model)
        }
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
}

@Composable
private fun SignedIn(ui: AccountUi, signOut: () -> Unit) {
    Text(stringResource(R.string.signed_in_as), style = MaterialTheme.typography.labelLarge)
    Text(ui.signedInAs.orEmpty(), style = MaterialTheme.typography.titleLarge)
    if (ui.replaced) Text(stringResource(R.string.replaced))
    Button(onClick = signOut, enabled = !ui.busy) { Text(stringResource(R.string.sign_out)) }
}

@Composable
private fun SignedOut(ui: AccountUi, model: AccountViewModel) {
    var registering by rememberSaveable { mutableStateOf(true) }
    var name by rememberSaveable { mutableStateOf("") }
    // Passwords are kept out of saved state, which the system may write to disk.
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    val minChars = remember { minPasswordChars().toInt() }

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
    PasswordField(password, { password = it }, stringResource(R.string.password))
    if (registering) {
        PasswordField(again, { again = it }, stringResource(R.string.password_again))
        Text(stringResource(R.string.password_hint, minChars), style = MaterialTheme.typography.bodySmall)
    }
    Button(
        onClick = {
            if (registering) model.register(name, password, again) else model.signIn(name, password)
            password = ""
            again = ""
        },
        enabled = !ui.busy,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(stringResource(if (registering) R.string.register else R.string.sign_in))
    }
    TextButton(onClick = { registering = !registering }, enabled = !ui.busy) {
        Text(stringResource(if (registering) R.string.have_account else R.string.no_account))
    }
}

@Composable
private fun PasswordField(value: String, onValueChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth(),
    )
}
