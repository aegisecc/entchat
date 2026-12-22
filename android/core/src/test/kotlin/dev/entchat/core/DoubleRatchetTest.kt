package dev.entchat.core

import dev.entchat.core.crypto.B64
import dev.entchat.core.crypto.Bundle
import dev.entchat.core.crypto.CryptoException
import dev.entchat.core.crypto.DoubleRatchet
import dev.entchat.core.crypto.KeyPair
import dev.entchat.core.crypto.WirePreKey
import dev.entchat.core.crypto.X3dh
import java.nio.ByteBuffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DoubleRatchetTest {
    private fun pair(): Pair<DoubleRatchet, DoubleRatchet> {
        val keys = crypto.keys
        val bobId = keys.identity()
        val spk = keys.signedPreKey(bobId, 1)
        val bundle = Bundle(identityKey = B64.enc(bobId.publicKey), signedPreKey = WirePreKey(1, B64.enc(spk.publicKey), B64.enc(spk.signature)))
        val a = crypto.x3dh.initiate(keys.identity(), bundle)
        val b = crypto.x3dh.respond(bobId, a.header, object : X3dh.PreKeyLookup {
            override fun signedPreKey(id: Long) = KeyPair(spk.publicKey, spk.privateKey)
            override fun oneTimePreKey(id: Long) = null
        })
        return crypto.initiator(a.sharedKey, a.responderRatchetKey, a.associatedData) to crypto.responder(b.sharedKey, b.signedPreKey, b.associatedData)
    }

    private fun DoubleRatchet.dec(m: DoubleRatchet.Encrypted) = String(decrypt(m.header, m.ciphertext))
    private fun DoubleRatchet.enc(s: String) = encrypt(s.bytes())

    @Test fun `round trip across ratchet steps`() {
        val (alice, bob) = pair()
        repeat(5) {
            assertEquals("a$it", bob.dec(alice.enc("a$it")))
            assertEquals("b$it", alice.dec(bob.enc("b$it")))
        }
    }

    @Test fun `out of order delivery`() {
        val (alice, bob) = pair()
        val ms = (0..4).map { alice.enc("m$it") }
        assertEquals("m3", bob.dec(ms[3]))
        assertEquals(3, bob.skippedCount)
        assertEquals("m0", bob.dec(ms[0]))
        alice.dec(bob.enc("reply"))
        assertEquals("new", bob.dec(alice.enc("new")))
        assertEquals("m2", bob.dec(ms[2]))
        assertEquals("m4", bob.dec(ms[4]))
        assertEquals(1, bob.skippedCount)
    }

    @Test fun `forward secrecy - replay and stolen state cannot decrypt past messages`() {
        val (alice, bob) = pair()
        val m = alice.enc("once")
        bob.dec(m)
        assertFailsWith<CryptoException> { bob.dec(m) }
        alice.dec(bob.enc("r"))
        val stolen = crypto.restore(bob.toState())
        assertFailsWith<CryptoException> { stolen.dec(m) }
    }

    @Test fun `break-in recovery after a post-compromise DH round trip`() {
        val (alice, bob) = pair()
        bob.dec(alice.enc("0"))
        val stolen = crypto.restore(bob.toState())
        val m1 = alice.enc("1"); assertEquals("1", stolen.dec(m1)); bob.dec(m1)
        alice.dec(bob.enc("r1"))
        val m2 = alice.enc("2"); assertEquals("2", stolen.dec(m2)); bob.dec(m2)
        alice.dec(bob.enc("r2")) // Bob now uses a keypair the attacker never saw
        val m3 = alice.enc("post-compromise")
        assertEquals("post-compromise", bob.dec(m3))
        assertFailsWith<CryptoException> { stolen.dec(m3) }
    }

    @Test fun `tampering is rejected and does not mutate state`() {
        val (alice, bob) = pair()
        val m = alice.enc("hello")
        val before = bob.toState()
        val badCt = m.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFailsWith<CryptoException> { bob.decrypt(m.header, badCt) }
        val badHdr = m.header.copyOf().also { it[39] = 5 }
        assertFailsWith<CryptoException> { bob.decrypt(badHdr, m.ciphertext) }
        assertEquals(before, bob.toState())
        assertEquals("hello", bob.dec(m))
    }

    @Test fun `skip limit and cache cap`() {
        val (alice, bob) = pair()
        val m = alice.enc("x")
        val hdr = m.header.copyOf(); ByteBuffer.wrap(hdr).putInt(36, DoubleRatchet.MAX_SKIP + 5)
        assertFailsWith<CryptoException> { bob.decrypt(hdr, m.ciphertext) }
        assertEquals(0, bob.skippedCount)
        bob.dec(m)
        repeat(2) {
            repeat(900) { alice.enc("skip") }
            bob.dec(alice.enc("land"))
            alice.dec(bob.enc("r"))
        }
        assertTrue(bob.skippedCount <= DoubleRatchet.MAX_SKIPPED_CACHE)
    }

    @Test fun `identical plaintexts give different ciphertexts`() {
        val (alice, _) = pair()
        assertFalse(alice.enc("same").ciphertext.contentEquals(alice.enc("same").ciphertext))
    }
}
