package dev.entchat.core

import dev.entchat.core.crypto.CryptoException
import dev.entchat.core.store.EncryptedStore
import dev.entchat.core.store.InMemoryBackend
import dev.entchat.core.store.StoredKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class StoreTest {
    @Test fun `encrypted store round trip, no plaintext at rest, wrong key fails`() {
        val backend = InMemoryBackend()
        val key = crypto.sodium.random(32)
        val store = EncryptedStore(crypto.sodium, backend) { key.copyOf() }
        store.state.identity = StoredKey("pub", "TOP-SECRET-PRIVATE")
        store.save()
        assertFalse(String(backend.bytes!!, Charsets.ISO_8859_1).contains("TOP-SECRET"))
        assertEquals("TOP-SECRET-PRIVATE", EncryptedStore(crypto.sodium, backend) { key.copyOf() }.state.identity!!.privateKey)
        assertFailsWith<CryptoException> { EncryptedStore(crypto.sodium, backend) { crypto.sodium.random(32) } }
        backend.bytes!![30] = (backend.bytes!![30].toInt() xor 1).toByte()
        assertFailsWith<CryptoException> { EncryptedStore(crypto.sodium, backend) { key.copyOf() } }
    }
}
