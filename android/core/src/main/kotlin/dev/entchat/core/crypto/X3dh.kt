package dev.entchat.core.crypto

import kotlinx.serialization.Serializable

/** Wire format of the X3DH header carried by initial messages (same JSON as the JS client). */
@Serializable
data class X3dhHeader(val identityKey: String, val ephemeralKey: String, val signedPreKeyId: Long, val oneTimePreKeyId: Long?)

@Serializable
data class WirePreKey(val keyId: Long, val publicKey: String, val signature: String? = null)

@Serializable
data class Bundle(val userId: String? = null, val username: String? = null, val identityKey: String, val signedPreKey: WirePreKey, val oneTimePreKey: WirePreKey? = null)

/** Mirrors src/crypto/x3dh.js exactly (F prefix, HKDF info, AD layout). */
class X3dh(private val s: Sodium, private val kdf: Kdf, private val keys: Keys) {

    class Initiated(val sharedKey: ByteArray, val associatedData: ByteArray, val responderRatchetKey: ByteArray, val header: X3dhHeader, val remoteIdentityKey: ByteArray)
    class Responded(val sharedKey: ByteArray, val associatedData: ByteArray, val signedPreKey: KeyPair, val remoteIdentityKey: ByteArray)

    interface PreKeyLookup {
        fun signedPreKey(id: Long): KeyPair?
        fun oneTimePreKey(id: Long): KeyPair?
    }

    private fun deriveSK(dhs: List<ByteArray>): ByteArray {
        val ikm = concat(F, *dhs.toTypedArray())
        val sk = kdf.hkdf(ikm, ByteArray(32), INFO, 32)
        s.wipe(ikm); dhs.forEach { s.wipe(it) }
        return sk
    }

    private fun ad(ikInitiator: ByteArray, ikResponder: ByteArray) = concat(AD_PREFIX, ikInitiator, ikResponder)

    fun initiate(identity: KeyPair, bundle: Bundle): Initiated {
        val ikB = B64.dec(bundle.identityKey)
        val spkPub = B64.dec(bundle.signedPreKey.publicKey)
        val sig = B64.dec(bundle.signedPreKey.signature ?: throw CryptoException("missing SPK signature"))
        // Server is untrusted: reject an SPK not signed by the claimed identity.
        if (!keys.verifySignedPreKey(ikB, bundle.signedPreKey.keyId, spkPub, sig)) throw CryptoException("Signed prekey signature verification failed")
        val ek = keys.x25519()
        val ikAdh = s.edSkToX25519(identity.privateKey)
        val ikBdh = s.edPkToX25519(ikB)
        val dhs = mutableListOf(s.dh(ikAdh, spkPub), s.dh(ek.privateKey, ikBdh), s.dh(ek.privateKey, spkPub))
        val opk = bundle.oneTimePreKey
        if (opk != null) dhs.add(s.dh(ek.privateKey, B64.dec(opk.publicKey)))
        val sk = deriveSK(dhs)
        val header = X3dhHeader(B64.enc(identity.publicKey), B64.enc(ek.publicKey), bundle.signedPreKey.keyId, opk?.keyId)
        s.wipe(ek.privateKey, ikAdh)
        return Initiated(sk, ad(identity.publicKey, ikB), spkPub, header, ikB)
    }

    fun respond(identity: KeyPair, header: X3dhHeader, lookup: PreKeyLookup): Responded {
        val ikA = B64.dec(header.identityKey)
        val ek = B64.dec(header.ephemeralKey)
        if (ikA.size != 32 || ek.size != 32) throw CryptoException("Malformed X3DH header")
        val spk = lookup.signedPreKey(header.signedPreKeyId) ?: throw CryptoException("Unknown signed prekey ${header.signedPreKeyId}")
        val opk = header.oneTimePreKeyId?.let { lookup.oneTimePreKey(it) ?: throw CryptoException("One-time prekey $it unavailable (consumed or replayed)") }
        val ikBdh = s.edSkToX25519(identity.privateKey)
        val ikAdh = s.edPkToX25519(ikA)
        val dhs = mutableListOf(s.dh(spk.privateKey, ikAdh), s.dh(ikBdh, ek), s.dh(spk.privateKey, ek))
        if (opk != null) dhs.add(s.dh(opk.privateKey, ek))
        val sk = deriveSK(dhs)
        s.wipe(ikBdh)
        return Responded(sk, ad(ikA, identity.publicKey), spk, ikA)
    }

    companion object {
        val F = ByteArray(32) { 0xff.toByte() }
        const val INFO = "EntChat-X3DH-v1"
        val AD_PREFIX = utf8("EntChat-AD-v1")
    }
}
