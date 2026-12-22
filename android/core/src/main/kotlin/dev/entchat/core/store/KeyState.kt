package dev.entchat.core.store

import dev.entchat.core.crypto.RatchetState
import dev.entchat.core.crypto.X3dhHeader
import kotlinx.serialization.Serializable

@Serializable
data class StoredKey(val publicKey: String, val privateKey: String, val signature: String? = null, val createdAt: Long = 0)

@Serializable
data class StoredSession(var ratchet: RatchetState, val ephemeral: String, var pendingX3dh: X3dhHeader?, val createdAt: Long)

@Serializable
data class TrustedIdentity(val key: String, var verified: Boolean, val firstSeen: Long)

@Serializable
data class StoredMessage(val id: String, val peerId: String, val outgoing: Boolean, val body: String, val sentAt: Long, var status: String)

/**
 * Everything secret on the device. Serialised to JSON and encrypted as a whole by
 * [EncryptedStore]; never written anywhere in plaintext.
 */
@Serializable
data class KeyState(
    var identity: StoredKey? = null,
    val spks: MutableMap<Long, StoredKey> = mutableMapOf(),
    val opks: MutableMap<Long, StoredKey> = mutableMapOf(),
    var nextSpkId: Long = 1,
    var nextOpkId: Long = 1,
    val sessions: MutableMap<String, MutableList<StoredSession>> = mutableMapOf(),
    val trusted: MutableMap<String, TrustedIdentity> = mutableMapOf(),
    val seen: MutableList<String> = mutableListOf(),
    /** Local message history (decrypted). Lives only inside the encrypted store. */
    val history: MutableMap<String, MutableList<StoredMessage>> = mutableMapOf(),
)
