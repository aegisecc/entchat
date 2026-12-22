package dev.entchat.android

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.SodiumAndroid
import dev.entchat.android.security.FileBackend
import dev.entchat.android.security.KeystoreKeyProvider
import dev.entchat.core.client.ApiException
import dev.entchat.core.client.ChatClient
import dev.entchat.core.client.ClientEvent
import dev.entchat.core.client.IdentityChangedException
import dev.entchat.core.client.MfaRequiredException
import dev.entchat.core.client.UserInfo
import dev.entchat.core.crypto.Crypto
import dev.entchat.core.crypto.Sodium
import dev.entchat.core.store.EncryptedStore
import dev.entchat.core.store.StoredMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

sealed interface Screen {
    data object Login : Screen
    data object Contacts : Screen
    data class Chat(val peer: UserInfo) : Screen
    data class Safety(val peer: UserInfo) : Screen
}

data class UiState(
    val screen: Screen = Screen.Login,
    val busy: Boolean = false,
    val error: String? = null,
    val mfaToken: String? = null,
    val serverUrl: String = "",
    val username: String = "",
    val me: UserInfo? = null,
    val connected: Boolean = false,
    val users: List<UserInfo> = emptyList(),
    val online: Set<String> = emptySet(),
    val typing: Set<String> = emptySet(),
    val conversations: Map<String, List<StoredMessage>> = emptyMap(),
    val unread: Map<String, Int> = emptyMap(),
    /** peerId -> new identity key ("" when only the server's advisory push is known). */
    val identityAlerts: Map<String, String> = emptyMap(),
    /** Peers whose safety number the user confirmed out of band. */
    val verified: Set<String> = emptySet(),
)

class ChatViewModel(app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences("entchat", Context.MODE_PRIVATE) // non-secret: last server + username
    private val crypto: Crypto by lazy { Crypto(Sodium(LazySodiumAndroid(SodiumAndroid()))) }
    private val http = OkHttpClient.Builder().pingInterval(25, TimeUnit.SECONDS).build()

    private val _state = MutableStateFlow(UiState(serverUrl = prefs.getString("server", "") ?: "", username = prefs.getString("user", "") ?: ""))
    val state: StateFlow<UiState> = _state

    private var client: ChatClient? = null
    private var password: String? = null
    private var eventsJob: Job? = null
    private var reconnectJob: Job? = null
    private val typingClear = mutableMapOf<String, Job>()
    private var lastTypingSent = 0L

    fun dismissError() = _state.update { it.copy(error = null) }

    // ------------------------------------------------------------------ login
    fun login(server: String, username: String, pw: String) {
        val url = server.trim().trimEnd('/')
        if (!url.startsWith("https://") && !(BuildConfig.ALLOW_CLEARTEXT && url.startsWith("http://"))) {
            _state.update { it.copy(error = "Server URL must start with https://") }
            return
        }
        _state.update { it.copy(busy = true, error = null, serverUrl = url, username = username) }
        viewModelScope.launch {
            try {
                val c = withContext(Dispatchers.IO) {
                    val account = "$url|${username.lowercase()}"
                    val store = EncryptedStore(crypto.sodium, FileBackend(getApplication(), account), KeystoreKeyProvider(getApplication(), account))
                    ChatClient(url, crypto, store, viewModelScope, http)
                }
                client = c
                password = pw
                try { c.login(username, pw) } catch (e: MfaRequiredException) {
                    _state.update { it.copy(busy = false, mfaToken = e.mfaToken) }
                    return@launch
                }
                onSignedIn(c)
            } catch (e: Exception) {
                fail(e)
            }
        }
    }

    fun submitTotp(code: String) {
        val c = client ?: return
        val token = _state.value.mfaToken ?: return
        _state.update { it.copy(busy = true, error = null) }
        viewModelScope.launch {
            try { c.loginTotp(token, code.trim()); _state.update { it.copy(mfaToken = null) }; onSignedIn(c) } catch (e: Exception) { fail(e) }
        }
    }

    fun cancelMfa() = _state.update { it.copy(mfaToken = null, busy = false) }

    private suspend fun onSignedIn(c: ChatClient) {
        prefs.edit().putString("server", _state.value.serverUrl).putString("user", _state.value.username).apply()
        c.ensureKeys(password) // first run on this device publishes IK/SPK/OPKs; later: rotation + top-up
        password = null
        eventsJob?.cancel()
        eventsJob = viewModelScope.launch { c.events.collect(::onEvent) }
        c.connect()
        val me = UserInfo(c.userId!!, c.username!!)
        val users = c.directory().filter { it.id != me.id }
        _state.update { s ->
            s.copy(busy = false, me = me, users = users, screen = Screen.Contacts,
                conversations = users.associate { u -> u.id to c.conversation(u.id) })
        }
    }

    private fun fail(e: Exception) {
        val msg = when (e) {
            is ApiException -> when (e.status) {
                401 -> "Invalid credentials"
                403 -> "Not allowed: ${e.message}"
                429 -> "Too many attempts, try again later"
                else -> e.message
            }
            is java.net.ConnectException, is java.net.UnknownHostException -> "Cannot reach server"
            is javax.net.ssl.SSLException -> "TLS error: certificate not trusted"
            else -> e.message ?: e.toString()
        }
        _state.update { it.copy(busy = false, error = msg) }
    }

    fun logout() {
        val c = client
        viewModelScope.launch {
            runCatching { c?.logout() }
            eventsJob?.cancel(); reconnectJob?.cancel()
            client = null
            _state.update { UiState(serverUrl = it.serverUrl, username = it.username) }
        }
    }

    // ------------------------------------------------------------------ events
    private fun refreshConversation(peerId: String) {
        val c = client ?: return
        _state.update { it.copy(conversations = it.conversations + (peerId to c.conversation(peerId))) }
    }

    private fun onEvent(e: ClientEvent) {
        when (e) {
            is ClientEvent.Ready -> { reconnectJob?.cancel(); _state.update { it.copy(connected = true, online = e.online.toSet()) } }
            is ClientEvent.Message -> {
                refreshConversation(e.from)
                val inChat = (_state.value.screen as? Screen.Chat)?.peer?.id == e.from
                _state.update { s ->
                    s.copy(typing = s.typing - e.from, unread = if (inChat) s.unread else s.unread + (e.from to (s.unread[e.from] ?: 0) + 1))
                }
                if (_state.value.users.none { it.id == e.from }) viewModelScope.launch { runCatching { reloadDirectory() } }
            }
            is ClientEvent.Receipt -> refreshConversation(e.to)
            is ClientEvent.Presence -> _state.update { it.copy(online = if (e.online) it.online + e.userId else it.online - e.userId) }
            is ClientEvent.Typing -> {
                _state.update { it.copy(typing = if (e.state) it.typing + e.from else it.typing - e.from) }
                typingClear.remove(e.from)?.cancel()
                if (e.state) typingClear[e.from] = viewModelScope.launch { delay(6000); _state.update { it.copy(typing = it.typing - e.from) } }
            }
            is ClientEvent.IdentityChanged -> _state.update { it.copy(identityAlerts = it.identityAlerts + (e.peerId to e.newKey.ifEmpty { it.identityAlerts[e.peerId] ?: "" })) }
            is ClientEvent.DecryptError -> _state.update { it.copy(error = "A message could not be decrypted and was discarded") }
            is ClientEvent.ServerError -> if (e.code != "replay") _state.update { it.copy(error = "Server: ${e.code}") }
            is ClientEvent.Closed -> onClosed(e)
            is ClientEvent.Error -> _state.update { it.copy(error = e.message) }
        }
    }

    private fun onClosed(e: ClientEvent.Closed) {
        _state.update { it.copy(connected = false) }
        if (client == null || _state.value.screen == Screen.Login) return
        when (e.code) {
            4403 -> { _state.update { UiState(serverUrl = it.serverUrl, username = it.username, error = "Your account was deactivated") }; client = null; return }
            1000 -> return
        }
        // Network blip / token expiry / server restart: refresh the session and reconnect with backoff.
        reconnectJob?.cancel()
        reconnectJob = viewModelScope.launch {
            var wait = 1000L
            while (client != null && !_state.value.connected) {
                delay(wait)
                val c = client ?: break
                try {
                    if (e.code == 4401) c.refresh()
                    c.connect()
                    return@launch
                } catch (ex: ApiException) {
                    if (ex.status == 401) { _state.update { UiState(serverUrl = it.serverUrl, username = it.username, error = "Session expired, please sign in again") }; client = null; return@launch }
                } catch (_: Exception) { /* retry */ }
                wait = (wait * 2).coerceAtMost(30_000)
            }
        }
    }

    private suspend fun reloadDirectory() {
        val c = client ?: return
        val me = _state.value.me
        val users = c.directory().filter { it.id != me?.id }
        _state.update { it.copy(users = users) }
    }

    fun refreshDirectory() { viewModelScope.launch { runCatching { reloadDirectory() }.onFailure { if (it is Exception) fail(it) } } }

    // ------------------------------------------------------------------ navigation
    fun openChat(peer: UserInfo) {
        refreshConversation(peer.id)
        _state.update { it.copy(screen = Screen.Chat(peer), unread = it.unread - peer.id) }
        syncVerified(peer.id)
    }

    fun openSafety(peer: UserInfo) { syncVerified(peer.id); _state.update { it.copy(screen = Screen.Safety(peer)) } }

    fun back() = _state.update {
        when (val s = it.screen) {
            is Screen.Safety -> it.copy(screen = Screen.Chat(s.peer))
            is Screen.Chat -> it.copy(screen = Screen.Contacts)
            else -> it
        }
    }

    // ------------------------------------------------------------------ messaging
    fun send(peer: UserInfo, text: String) {
        val c = client ?: return
        val body = text.trim()
        if (body.isEmpty()) return
        viewModelScope.launch {
            try { c.send(peer.id, body) } catch (e: IdentityChangedException) {
                _state.update { it.copy(error = "${peer.username}'s security key changed. Verify the safety number before sending.") }
            } catch (e: Exception) { fail(e) }
            refreshConversation(peer.id)
        }
        // optimistic refresh: the client adds the message to history synchronously-ish
        viewModelScope.launch { delay(50); refreshConversation(peer.id) }
    }

    fun onTyping(peer: UserInfo) {
        val now = System.currentTimeMillis()
        if (now - lastTypingSent > 3000) { lastTypingSent = now; client?.typing(peer.id, true) }
    }

    // ------------------------------------------------------------------ identity verification
    fun safetyNumber(peer: UserInfo): String? = client?.safetyNumber(peer.id)
    private fun syncVerified(peerId: String) {
        val v = client?.trustedIdentity(peerId)?.verified == true
        _state.update { it.copy(verified = if (v) it.verified + peerId else it.verified - peerId) }
    }

    fun markVerified(peer: UserInfo) {
        viewModelScope.launch { client?.markVerified(peer.id); syncVerified(peer.id) }
    }

    /** User confirmed out of band that the NEW key is genuine. */
    fun acceptNewIdentity(peer: UserInfo) {
        val key = _state.value.identityAlerts[peer.id]?.takeIf { it.isNotEmpty() } ?: return
        viewModelScope.launch {
            client?.trustIdentity(peer.id, key)
            _state.update { it.copy(identityAlerts = it.identityAlerts - peer.id) }
            syncVerified(peer.id)
        }
    }

    override fun onCleared() { client?.close() }
}
