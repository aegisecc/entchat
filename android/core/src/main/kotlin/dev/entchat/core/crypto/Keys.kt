package dev.entchat.core.crypto

/** Mirrors src/crypto/keys.js. Identity = Ed25519 (converted to X25519 for DH); prekeys = X25519. */
class KeyPair(val publicKey: ByteArray, val privateKey: ByteArray)
class SignedPreKey(val keyId: Long, val publicKey: ByteArray, val privateKey: ByteArray, val signature: ByteArray, val createdAt: Long)
class OneTimePreKey(val keyId: Long, val publicKey: ByteArray, val privateKey: ByteArray)

class Keys(private val s: Sodium) {

    fun x25519(): KeyPair {
        val sk = s.random(32)
        return KeyPair(s.scalarMultBase(sk), sk)
    }

    fun identity(): KeyPair { val (pk, sk) = s.signKeypair(); return KeyPair(pk, sk) }

    fun spkSignedMessage(keyId: Long, publicKey: ByteArray) = concat(SPK_PREFIX, u32be(keyId), publicKey)

    fun signedPreKey(identity: KeyPair, keyId: Long): SignedPreKey {
        val kp = x25519()
        val sig = s.sign(spkSignedMessage(keyId, kp.publicKey), identity.privateKey)
        return SignedPreKey(keyId, kp.publicKey, kp.privateKey, sig, System.currentTimeMillis())
    }

    fun verifySignedPreKey(identityPublic: ByteArray, keyId: Long, publicKey: ByteArray, signature: ByteArray): Boolean =
        try { s.verify(signature, spkSignedMessage(keyId, publicKey), identityPublic) } catch (_: Exception) { false }

    fun oneTimePreKeys(startId: Long, count: Int): List<OneTimePreKey> =
        (0 until count).map { val kp = x25519(); OneTimePreKey(startId + it, kp.publicKey, kp.privateKey) }

    /** Safety-number half: identical algorithm to keys.js fingerprintHalf (5200 x BLAKE2b-512). */
    fun fingerprintHalf(userId: String, ik: ByteArray): String {
        var h = s.genericHash(64, concat(utf8("EntChat-Fingerprint-v1"), ik, utf8(userId)))
        repeat(5200) { h = s.genericHash(64, concat(h, ik)) }
        val sb = StringBuilder()
        for (i in 0 until 6) {
            var n = 0L
            for (j in 0 until 5) n = n * 256 + (h[i * 5 + j].toInt() and 0xff)
            sb.append((n % 100000).toString().padStart(5, '0'))
        }
        return sb.toString()
    }

    fun safetyNumber(userA: String, ikA: ByteArray, userB: String, ikB: ByteArray): String {
        val halves = listOf(userA to fingerprintHalf(userA, ikA), userB to fingerprintHalf(userB, ikB)).sortedWith { x, y -> if (x.first < y.first) -1 else 1 }
        return halves.joinToString("") { it.second }.chunked(5).joinToString(" ")
    }

    companion object {
        val SPK_PREFIX = utf8("EntChat-SignedPreKey-v1:")
        const val SPK_ROTATION_MS = 7L * 24 * 3600 * 1000
        const val SPK_RETENTION_MS = 30L * 24 * 3600 * 1000
        const val OPK_BATCH = 100
        const val OPK_LOW_WATERMARK = 10
    }
}
