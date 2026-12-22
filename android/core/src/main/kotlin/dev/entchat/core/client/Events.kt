package dev.entchat.core.client

sealed interface ClientEvent {
    data class Ready(val online: List<String>) : ClientEvent
    data class Message(val id: String, val from: String, val body: String, val sentAt: Long) : ClientEvent
    data class Receipt(val id: String, val to: String, val status: String) : ClientEvent
    data class Presence(val userId: String, val online: Boolean) : ClientEvent
    data class Typing(val from: String, val state: Boolean) : ClientEvent
    data class IdentityChanged(val peerId: String, val newKey: String) : ClientEvent
    data class DecryptError(val id: String, val from: String, val reason: String) : ClientEvent
    data class ServerError(val code: String, val ref: String?) : ClientEvent
    data class Closed(val code: Int, val reason: String) : ClientEvent
    data class Error(val message: String) : ClientEvent
}

class ApiException(val status: Int, message: String) : Exception(message)
class IdentityChangedException(val peerId: String) : Exception("identity key for $peerId changed - verify the safety number before continuing")
class MfaRequiredException(val mfaToken: String) : Exception("mfa required")

/** ISO/IEC 7816-4 padding to 256-byte buckets (same as the JS client). */
object Padding {
    const val BLOCK = 256
    fun pad(b: ByteArray): ByteArray {
        val len = ((b.size + 1 + BLOCK - 1) / BLOCK) * BLOCK
        val out = ByteArray(len); b.copyInto(out); out[b.size] = 0x80.toByte()
        return out
    }
    fun unpad(b: ByteArray): ByteArray {
        var i = b.size - 1
        while (i >= 0 && b[i] == 0.toByte()) i--
        if (i < 0 || b[i] != 0x80.toByte()) throw IllegalArgumentException("bad padding")
        return b.copyOfRange(0, i)
    }
}
