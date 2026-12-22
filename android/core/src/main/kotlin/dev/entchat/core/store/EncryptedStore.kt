package dev.entchat.core.store

import dev.entchat.core.crypto.CryptoException
import dev.entchat.core.crypto.Sodium
import dev.entchat.core.crypto.concat
import dev.entchat.core.crypto.utf8
import kotlinx.serialization.json.Json

/** Where the encrypted blob lives (file on Android, memory in tests). Writes must be atomic. */
interface StorageBackend {
    fun read(): ByteArray?
    fun write(bytes: ByteArray)
    fun delete()
}

/**
 * Supplies the 32-byte data key. On Android this is a random key wrapped by a
 * hardware-backed Android Keystore AES-GCM key (see app: KeystoreKeyProvider), which is
 * stronger than a password KDF: the wrapping key cannot be extracted from the TEE/StrongBox,
 * so a copied app-data directory is useless off-device.
 */
fun interface KeyProvider { fun dataKey(): ByteArray }

class InMemoryBackend : StorageBackend {
    var bytes: ByteArray? = null
    override fun read() = bytes
    override fun write(bytes: ByteArray) { this.bytes = bytes }
    override fun delete() { bytes = null }
}

/**
 * Format: version(1) || nonce(24) || XChaCha20-Poly1305(json, AD = MAGIC || version).
 * XChaCha's 192-bit random nonce is safe for unbounded re-saves under one key.
 */
class EncryptedStore(private val sodium: Sodium, private val backend: StorageBackend, keyProvider: KeyProvider) {
    private val key = keyProvider.dataKey()
    var state: KeyState = load()
        private set

    private fun load(): KeyState {
        val raw = backend.read() ?: return KeyState()
        if (raw.isEmpty() || raw[0] != VERSION) throw CryptoException("unsupported keystore version")
        val nonce = raw.copyOfRange(1, 25)
        val pt = try { sodium.xAeadDecrypt(raw.copyOfRange(25, raw.size), AD, nonce, key) } catch (e: CryptoException) {
            throw CryptoException("keystore corrupted or key unavailable")
        }
        val st = json.decodeFromString(KeyState.serializer(), pt.toString(Charsets.UTF_8))
        sodium.wipe(pt)
        return st
    }

    @Synchronized
    fun save() {
        val pt = utf8(json.encodeToString(KeyState.serializer(), state))
        val nonce = sodium.random(24)
        val ct = sodium.xAeadEncrypt(pt, AD, nonce, key)
        sodium.wipe(pt)
        backend.write(concat(byteArrayOf(VERSION), nonce, ct))
    }

    /** Destroy all local key material (e.g. account switch). */
    fun wipe() { state = KeyState(); backend.delete() }

    companion object {
        const val VERSION: Byte = 1
        val AD = utf8("EntChat-Device-Keystore-v1")
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    }
}
