package dev.entchat.android

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.entchat.android.ui.ChatScreen
import dev.entchat.android.ui.ContactsScreen
import dev.entchat.android.ui.EntChatTheme
import dev.entchat.android.ui.LoginScreen
import dev.entchat.android.ui.SafetyScreen

class MainActivity : ComponentActivity() {
    private val vm: ChatViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FLAG_SECURE: no screenshots, no screen recording, blank thumbnail in Recents.
        // Decrypted messages must not leak via screen capture (threat model T3).
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContent {
            EntChatTheme {
                val state by vm.state.collectAsStateWithLifecycle()
                BackHandler(enabled = state.screen is Screen.Chat || state.screen is Screen.Safety) { vm.back() }
                when (val s = state.screen) {
                    Screen.Login -> LoginScreen(state, vm)
                    Screen.Contacts -> ContactsScreen(state, vm)
                    is Screen.Chat -> ChatScreen(state, s.peer, vm)
                    is Screen.Safety -> SafetyScreen(state, s.peer, vm)
                }
            }
        }
    }
}
