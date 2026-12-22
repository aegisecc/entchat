package dev.entchat.core.crypto

/**
 * Same KDF construction as src/crypto/kdf.js (see that file for the rationale):
 *  - HKDF-SHA-256 (RFC 5869) where new key material is mixed in (X3DH, root ratchet);
 *  - crypto_kdf_derive_from_key (BLAKE2b PRF) for the symmetric chain step.
 * Labels and contexts MUST stay byte-identical to the JS side.
 */
class Kdf(private val s: Sodium) {

    fun hkdf(ikm: ByteArray, salt: ByteArray? = null, info: ByteArray = ByteArray(0), length: Int = 32): ByteArray {
        require(length <= 255 * 32)
        val prk = s.hmacSha256(if (salt == null || salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArray(length)
        var prev = ByteArray(0)
        var off = 0
        var i = 1
        while (off < length) {
            val t = s.hmacSha256(prk, concat(prev, info, byteArrayOf(i.toByte())))
            t.copyInto(out, off, 0, minOf(32, length - off))
            off += 32; i++
            s.wipe(prev); prev = t
        }
        s.wipe(prk, prev)
        return out
    }

    fun hkdf(ikm: ByteArray, salt: ByteArray?, info: String, length: Int) = hkdf(ikm, salt, utf8(info), length)

    data class ChainStep(val chainKey: ByteArray, val messageKey: ByteArray)
    data class RootStep(val rootKey: ByteArray, val chainKey: ByteArray)

    /** KDF_CK. Caller wipes the old chain key. */
    fun chain(chainKey: ByteArray) = ChainStep(
        chainKey = s.kdfDerive(32, CK_SUBKEY_ID, CK_CONTEXT, chainKey),
        messageKey = s.kdfDerive(32, MK_SUBKEY_ID, CK_CONTEXT, chainKey),
    )

    /** KDF_RK: root key is the HKDF salt (Double Ratchet spec §5.2). */
    fun root(rootKey: ByteArray, dhOut: ByteArray): RootStep {
        val okm = hkdf(dhOut, rootKey, "EntChat-DoubleRatchet-Root-v1", 64)
        val r = RootStep(okm.copyOfRange(0, 32), okm.copyOfRange(32, 64))
        s.wipe(okm)
        return r
    }

    companion object {
        const val CK_CONTEXT = "EChatCK1"
        const val MK_SUBKEY_ID = 1L
        const val CK_SUBKEY_ID = 2L
    }
}
