package dev.entchat.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ExitToApp
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.entchat.android.BuildConfig
import dev.entchat.android.ChatViewModel
import dev.entchat.android.UiState
import dev.entchat.core.client.UserInfo
import dev.entchat.core.store.StoredMessage
import java.text.DateFormat
import java.util.Date

/** Shows [UiState.error] as a snackbar and clears it. */
@Composable
private fun ErrorSnackbar(state: UiState, vm: ChatViewModel, host: SnackbarHostState) {
    LaunchedEffect(state.error) {
        state.error?.let { host.showSnackbar(it); vm.dismissError() }
    }
}

// ============================================================================ Login
@Composable
fun LoginScreen(state: UiState, vm: ChatViewModel) {
    val host = remember { SnackbarHostState() }
    ErrorSnackbar(state, vm, host)
    var server by rememberSaveable { mutableStateOf(state.serverUrl.ifEmpty { if (BuildConfig.ALLOW_CLEARTEXT) "http://192.168.1.10:8443" else "https://" }) }
    var user by rememberSaveable { mutableStateOf(state.username) }
    var pw by remember { mutableStateOf("") } // not saved across process death on purpose
    var code by remember { mutableStateOf("") }

    Scaffold(snackbarHost = { SnackbarHost(host) }) { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(Icons.Filled.Lock, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.height(12.dp))
            Text("EntChat", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            Text("End-to-end encrypted messaging", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(32.dp))
            if (state.mfaToken == null) {
                OutlinedTextField(server, { server = it }, Modifier.fillMaxWidth(), label = { Text("Server") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text("Username") }, singleLine = true)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(pw, { pw = it }, Modifier.fillMaxWidth(), label = { Text("Password") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                Spacer(Modifier.height(20.dp))
                Button({ vm.login(server, user, pw) }, Modifier.fillMaxWidth().height(48.dp), enabled = !state.busy && user.isNotBlank() && pw.isNotEmpty()) {
                    if (state.busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) else Text("Sign in")
                }
                if (BuildConfig.ALLOW_CLEARTEXT) {
                    Spacer(Modifier.height(12.dp))
                    Text("Debug build: http:// allowed for a LAN dev server.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                Text("Two-factor authentication", style = MaterialTheme.typography.titleMedium)
                Text("Enter the 6-digit code from your authenticator app", style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(code, { if (it.length <= 6 && it.all(Char::isDigit)) code = it }, Modifier.fillMaxWidth(),
                    label = { Text("Code") }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    textStyle = MaterialTheme.typography.headlineSmall.copy(fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center, letterSpacing = 6.sp))
                Spacer(Modifier.height(20.dp))
                Button({ vm.submitTotp(code) }, Modifier.fillMaxWidth().height(48.dp), enabled = !state.busy && code.length == 6) {
                    if (state.busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) else Text("Verify")
                }
                TextButton({ vm.cancelMfa(); code = "" }) { Text("Back") }
            }
        }
    }
}

// ============================================================================ Contacts
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ContactsScreen(state: UiState, vm: ChatViewModel) {
    val host = remember { SnackbarHostState() }
    ErrorSnackbar(state, vm, host)
    var confirmLogout by remember { mutableStateOf(false) }
    val sorted = remember(state.users, state.conversations) {
        state.users.sortedWith(compareByDescending<UserInfo> { state.conversations[it.id]?.lastOrNull()?.sentAt ?: 0L }.thenBy { it.username.lowercase() })
    }
    Scaffold(
        snackbarHost = { SnackbarHost(host) },
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Chats")
                        Text(
                            (state.me?.username ?: "") + if (state.connected) " · connected" else " · connecting…",
                            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton({ vm.refreshDirectory() }) { Icon(Icons.Filled.Refresh, "Refresh directory") }
                    IconButton({ confirmLogout = true }) { Icon(Icons.AutoMirrored.Filled.ExitToApp, "Sign out") }
                },
            )
        },
    ) { pad ->
        if (sorted.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(pad), contentAlignment = Alignment.Center) {
                Text("No other users in the directory yet", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        LazyColumn(Modifier.fillMaxSize().padding(pad)) {
            items(sorted, key = { it.id }) { u ->
                val last = state.conversations[u.id]?.lastOrNull()
                Row(Modifier.fillMaxWidth().clickable { vm.openChat(u) }.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(u.username, online = u.id in state.online)
                    Column(Modifier.weight(1f).padding(start = 14.dp)) {
                        Text(u.username, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val preview = when {
                            u.id in state.typing -> "typing…"
                            last != null -> (if (last.outgoing) "You: " else "") + last.body
                            else -> "Tap to start an encrypted chat"
                        }
                        Text(preview, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (u.id in state.identityAlerts) Icon(Icons.Filled.Warning, "Security key changed", tint = MaterialTheme.colorScheme.error)
                    state.unread[u.id]?.let { Badge { Text("$it") } }
                }
                HorizontalDivider(Modifier.padding(start = 74.dp))
            }
        }
    }
    if (confirmLogout) {
        AlertDialog(
            onDismissRequest = { confirmLogout = false },
            title = { Text("Sign out?") },
            text = { Text("Your keys and message history stay encrypted on this device.") },
            confirmButton = { TextButton({ confirmLogout = false; vm.logout() }) { Text("Sign out") } },
            dismissButton = { TextButton({ confirmLogout = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Avatar(name: String, online: Boolean) {
    Box {
        Box(Modifier.size(46.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer), contentAlignment = Alignment.Center) {
            Text(name.take(1).uppercase(), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
        }
        if (online) Box(Modifier.align(Alignment.BottomEnd).size(13.dp).clip(CircleShape).background(MaterialTheme.colorScheme.surface).padding(2.dp).clip(CircleShape).background(VerifiedGreen))
    }
}

// ============================================================================ Chat
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(state: UiState, peer: UserInfo, vm: ChatViewModel) {
    val host = remember { SnackbarHostState() }
    ErrorSnackbar(state, vm, host)
    val messages = state.conversations[peer.id].orEmpty()
    var text by rememberSaveable(peer.id) { mutableStateOf("") }
    val listState = rememberLazyListState()
    LaunchedEffect(messages.size) { if (messages.isNotEmpty()) listState.animateScrollToItem(messages.size - 1) }
    val alert = peer.id in state.identityAlerts
    val verified = peer.id in state.verified

    Scaffold(
        snackbarHost = { SnackbarHost(host) },
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton({ vm.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                title = {
                    Column {
                        Text(peer.username)
                        Text(
                            when { peer.id in state.typing -> "typing…"; peer.id in state.online -> "online"; else -> "offline" },
                            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton({ vm.openSafety(peer) }) {
                        when {
                            alert -> Icon(Icons.Filled.Warning, "Security key changed", tint = MaterialTheme.colorScheme.error)
                            verified -> Icon(Icons.Filled.CheckCircle, "Verified", tint = VerifiedGreen)
                            else -> Icon(Icons.Filled.Lock, "Verify safety number")
                        }
                    }
                },
            )
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).imePadding()) {
            if (alert) {
                Card(Modifier.fillMaxWidth().padding(8.dp).clickable { vm.openSafety(peer) }, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Text("${peer.username}'s security key changed. Messages are blocked until you verify the new safety number. Tap to review.",
                        Modifier.padding(12.dp), color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
                }
            }
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = listState, contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                item {
                    Text("🔒 Messages are end-to-end encrypted. The server only relays ciphertext.",
                        Modifier.fillMaxWidth().padding(bottom = 8.dp), textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                items(messages, key = { it.id }) { Bubble(it) }
            }
            Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    text, { text = it; vm.onTyping(peer) }, Modifier.weight(1f), placeholder = { Text("Message") },
                    shape = RoundedCornerShape(24.dp), maxLines = 5, enabled = !alert,
                )
                IconButton({ vm.send(peer, text); text = "" }, enabled = text.isNotBlank() && !alert) {
                    Icon(Icons.AutoMirrored.Filled.Send, "Send", tint = if (text.isNotBlank() && !alert) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline)
                }
            }
        }
    }
}

@Composable
private fun Bubble(m: StoredMessage) {
    val time = remember(m.sentAt) { DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(m.sentAt)) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.outgoing) Arrangement.End else Arrangement.Start) {
        Surface(
            shape = RoundedCornerShape(16.dp, 16.dp, if (m.outgoing) 4.dp else 16.dp, if (m.outgoing) 16.dp else 4.dp),
            color = if (m.outgoing) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.widthIn(max = 300.dp),
        ) {
            Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                val fg = if (m.outgoing) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant
                Text(m.body, color = fg)
                Row(Modifier.align(Alignment.End), verticalAlignment = Alignment.CenterVertically) {
                    Text(time, style = MaterialTheme.typography.labelSmall, color = fg.copy(alpha = 0.7f))
                    if (m.outgoing) {
                        val (mark, color) = when (m.status) {
                            "sending" -> "  ⋯" to fg.copy(alpha = 0.7f)
                            "sent" -> "  ✓" to fg.copy(alpha = 0.7f)
                            "delivered" -> "  ✓✓" to fg
                            else -> "  ⚠ not sent" to Color(0xFFFFB4AB)
                        }
                        Text(mark, style = MaterialTheme.typography.labelSmall, color = color)
                    }
                }
            }
        }
    }
}

// ============================================================================ Safety number
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SafetyScreen(state: UiState, peer: UserInfo, vm: ChatViewModel) {
    val number = remember(peer.id, state.identityAlerts, state.verified) { vm.safetyNumber(peer) }
    val alertKey = state.identityAlerts[peer.id]
    val verified = peer.id in state.verified
    Scaffold(topBar = {
        TopAppBar(
            navigationIcon = { IconButton({ vm.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            title = { Text("Verify ${peer.username}") },
        )
    }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            if (alertKey != null) {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Security key changed", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onErrorContainer)
                        Text(
                            "${peer.username} has a new security key. This happens when they reinstall or change devices, but it is also exactly " +
                                "what an attacker intercepting the conversation would cause. Confirm with ${peer.username} in person or by phone before continuing.",
                            color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium,
                        )
                        if (alertKey.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            OutlinedButton({ vm.acceptNewIdentity(peer) }) { Text("I verified it — trust the new key") }
                        } else {
                            Text("Try sending a message to load the new key.", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onErrorContainer)
                        }
                    }
                }
                Spacer(Modifier.height(20.dp))
            }
            if (number == null) {
                Text("Exchange a message with ${peer.username} first; the safety number appears once their key is known.", textAlign = TextAlign.Center)
            } else {
                Text("Compare these numbers with ${peer.username}. If they match on both devices, nobody is intercepting your conversation.",
                    textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(24.dp))
                val groups = number.split(" ")
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        groups.chunked(4).forEach { row ->
                            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                                row.forEach { Text(it, fontFamily = FontFamily.Monospace, fontSize = 22.sp, letterSpacing = 1.sp) }
                            }
                            Spacer(Modifier.height(10.dp))
                        }
                    }
                }
                Spacer(Modifier.height(24.dp))
                if (verified) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.CheckCircle, null, tint = VerifiedGreen)
                        Text("  Verified", color = VerifiedGreen, fontWeight = FontWeight.SemiBold)
                    }
                } else if (alertKey == null) {
                    Button({ vm.markVerified(peer) }) { Text("Mark as verified") }
                }
            }
        }
    }
}
