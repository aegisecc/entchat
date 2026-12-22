package dev.entchat.core

import dev.entchat.core.crypto.B64
import dev.entchat.core.crypto.Bundle
import dev.entchat.core.crypto.CryptoException
import dev.entchat.core.crypto.KeyPair
import dev.entchat.core.crypto.WirePreKey
import dev.entchat.core.crypto.X3dh
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class X3dhTest {
    private val keys = crypto.keys

    inner class Bob(withOpk: Boolean = true) {
        val identity = keys.identity()
        val spk = keys.signedPreKey(identity, 1)
        val opks = keys.oneTimePreKeys(1, 3).associateBy { it.keyId }.toMutableMap()
        val bundle = Bundle(
            identityKey = B64.enc(identity.publicKey),
            signedPreKey = WirePreKey(1, B64.enc(spk.publicKey), B64.enc(spk.signature)),
            oneTimePreKey = if (withOpk) WirePreKey(1, B64.enc(opks[1]!!.publicKey)) else null,
        )
        val lookup = object : X3dh.PreKeyLookup {
            override fun signedPreKey(id: Long) = if (id == 1L) KeyPair(spk.publicKey, spk.privateKey) else null
            override fun oneTimePreKey(id: Long) = opks[id]?.let { KeyPair(it.publicKey, it.privateKey) }
        }
    }

    @Test fun `both sides derive the same key with and without OPK`() {
        for (withOpk in listOf(true, false)) {
            val bob = Bob(withOpk)
            val a = crypto.x3dh.initiate(keys.identity(), bob.bundle)
            val b = crypto.x3dh.respond(bob.identity, a.header, bob.lookup)
            assertContentEquals(a.sharedKey, b.sharedKey)
            assertContentEquals(a.associatedData, b.associatedData)
            assertEquals(if (withOpk) 1L else null, a.header.oneTimePreKeyId)
        }
    }

    @Test fun `forged signed prekey is rejected`() {
        val bob = Bob()
        val forged = bob.bundle.copy(signedPreKey = bob.bundle.signedPreKey.copy(publicKey = B64.enc(keys.x25519().publicKey)))
        assertFailsWith<CryptoException> { crypto.x3dh.initiate(keys.identity(), forged) }
        val swappedId = bob.bundle.copy(signedPreKey = bob.bundle.signedPreKey.copy(keyId = 99))
        assertFailsWith<CryptoException> { crypto.x3dh.initiate(keys.identity(), swappedId) }
    }

    @Test fun `replayed initial message fails once OPK is consumed`() {
        val bob = Bob()
        val a = crypto.x3dh.initiate(keys.identity(), bob.bundle)
        crypto.x3dh.respond(bob.identity, a.header, bob.lookup)
        bob.opks.remove(1L)
        assertFailsWith<CryptoException> { crypto.x3dh.respond(bob.identity, a.header, bob.lookup) }
    }

    @Test fun `low-order ephemeral key is rejected`() {
        val bob = Bob(false)
        val a = crypto.x3dh.initiate(keys.identity(), bob.bundle)
        assertFailsWith<CryptoException> { crypto.x3dh.respond(bob.identity, a.header.copy(ephemeralKey = B64.enc(ByteArray(32))), bob.lookup) }
    }

    @Test fun `safety numbers are symmetric and key-dependent`() {
        val a = keys.identity().publicKey; val b = keys.identity().publicKey
        val ab = keys.safetyNumber("alice", a, "bob", b)
        assertEquals(ab, keys.safetyNumber("bob", b, "alice", a))
        assertEquals(71, ab.length)
        assertNotEquals(ab, keys.safetyNumber("alice", a, "bob", keys.identity().publicKey))
    }
}
