package dev.entchat.core.crypto

import kotlinx.serialization.Serializable
import java.nio.ByteBuffer

/** Persisted ratchet state (base64url fields), analogous to DoubleRatchet.toJSON() in JS. */
@Serializable
data class RatchetState(
    val dhsPub: String?, val dhsPriv: String?, val dhr: String?, val rk: String?, val cks: String?, val ckr: String?,
    val ns: Long, val nr: Long, val pn: Long, val ad: String, val skipped: List<SkippedKey>,
)

@Serializable
data class SkippedKey(val id: String, val mk: String, val ts: Long)

class Header(val dh: ByteArray, val pn: Long, val n: Long)

/**
 * Double Ratchet, a line-for-line port of src/crypto/doubleRatchet.js (see it for the
 * primitive rationale). Wire-compatible: header = dh(32) || pn(u32 BE) || n(u32 BE);
 * AEAD = ChaCha20-Poly1305-IETF with (key, nonce) = HKDF(mk, "EntChat-MessageKey-v1", 44);
 * AD = X3DH AD || header bytes. Decrypt is transactional (clone, commit on success).
 */
class DoubleRatchet private constructor(private val s: Sodium, private val kdf: Kdf, private val keys: Keys) {
    private var dhs: KeyPair? = null
    private var dhr: ByteArray? = null
    private var rk: ByteArray? = null
    private var cks: ByteArray? = null
    private var ckr: ByteArray? = null
    private var ns = 0L
    private var nr = 0L
    private var pn = 0L
    private var ad = ByteArray(0)
    private val skipped = LinkedHashMap<String, Pair<ByteArray, Long>>() // insertion order = age (FIFO eviction)

    val skippedCount get() = skipped.size

    class Encrypted(val header: ByteArray, val ciphertext: ByteArray)

    fun encrypt(plaintext: ByteArray): Encrypted {
        val ck = cks ?: throw CryptoException("sending chain not initialised (await a reply)")
        val step = kdf.chain(ck)
        s.wipe(ck); cks = step.chainKey
        val header = encodeHeader(dhs!!.publicKey, pn, ns)
        ns += 1
        val ct = aeadEncrypt(step.messageKey, plaintext, concat(ad, header))
        s.wipe(step.messageKey) // forward secrecy
        return Encrypted(header, ct)
    }

    fun decrypt(headerBytes: ByteArray, ciphertext: ByteArray): ByteArray {
        val header = decodeHeader(headerBytes)
        val fullAd = concat(ad, headerBytes)
        expireSkipped()
        val sid = skippedId(header.dh, header.n)
        skipped[sid]?.let { (mk, _) ->
            val pt = aeadDecrypt(mk, ciphertext, fullAd) // throws -> cache untouched
            s.wipe(mk); skipped.remove(sid)
            return pt
        }
        val next = copy()
        if (next.dhr == null || !s.equal(header.dh, next.dhr!!)) {
            next.skip(header.pn)
            next.dhRatchet(header)
        }
        next.skip(header.n)
        val step = kdf.chain(next.ckr!!)
        s.wipe(next.ckr); next.ckr = step.chainKey
        next.nr += 1
        val pt = aeadDecrypt(step.messageKey, ciphertext, fullAd) // throws -> `next` discarded
        s.wipe(step.messageKey)
        commit(next)
        return pt
    }

    private fun skip(until: Long) {
        val ck0 = ckr ?: return
        if (until < nr) return
        if (until - nr > MAX_SKIP) throw CryptoException("refusing to skip ${until - nr} messages (max $MAX_SKIP)")
        var ck = ck0
        while (nr < until) {
            val step = kdf.chain(ck)
            s.wipe(ck); ck = step.chainKey; ckr = ck
            skipped[skippedId(dhr!!, nr)] = step.messageKey to System.currentTimeMillis()
            nr += 1
            while (skipped.size > MAX_SKIPPED_CACHE) {
                val oldest = skipped.entries.first()
                s.wipe(oldest.value.first); skipped.remove(oldest.key)
            }
        }
    }

    private fun dhRatchet(header: Header) {
        pn = ns; ns = 0; nr = 0
        dhr = header.dh.copyOf()
        var out = kdf.root(rk!!, s.dh(dhs!!.privateKey, dhr!!))
        s.wipe(rk); rk = out.rootKey
        s.wipe(ckr); ckr = out.chainKey
        s.wipe(dhs!!.privateKey)
        dhs = keys.x25519()
        out = kdf.root(rk!!, s.dh(dhs!!.privateKey, dhr!!))
        s.wipe(rk); rk = out.rootKey
        s.wipe(cks); cks = out.chainKey
    }

    private fun expireSkipped(now: Long = System.currentTimeMillis()) {
        val it = skipped.entries.iterator()
        while (it.hasNext()) { val e = it.next(); if (now - e.value.second > SKIPPED_KEY_TTL_MS) { s.wipe(e.value.first); it.remove() } }
    }

    private fun copy(): DoubleRatchet = fromState(s, kdf, keys, toState())

    private fun commit(next: DoubleRatchet) {
        skipped.values.forEach { s.wipe(it.first) }
        s.wipe(rk, cks, ckr, dhs?.privateKey)
        dhs = next.dhs; dhr = next.dhr; rk = next.rk; cks = next.cks; ckr = next.ckr
        ns = next.ns; nr = next.nr; pn = next.pn; ad = next.ad
        skipped.clear(); skipped.putAll(next.skipped)
    }

    private fun skippedId(dh: ByteArray, n: Long) = "${B64.enc(dh)}:$n"

    private fun messageKeys(mk: ByteArray): Pair<ByteArray, ByteArray> {
        val okm = kdf.hkdf(mk, null, "EntChat-MessageKey-v1", 44)
        val r = okm.copyOfRange(0, 32) to okm.copyOfRange(32, 44)
        s.wipe(okm)
        return r
    }

    private fun aeadEncrypt(mk: ByteArray, pt: ByteArray, ad: ByteArray): ByteArray {
        val (k, n) = messageKeys(mk)
        try { return s.aeadEncrypt(pt, ad, n, k) } finally { s.wipe(k, n) }
    }

    private fun aeadDecrypt(mk: ByteArray, ct: ByteArray, ad: ByteArray): ByteArray {
        val (k, n) = messageKeys(mk)
        try { return s.aeadDecrypt(ct, ad, n, k) } finally { s.wipe(k, n) }
    }

    fun toState() = RatchetState(
        dhs?.let { B64.enc(it.publicKey) }, dhs?.let { B64.enc(it.privateKey) }, dhr?.let(B64::enc), rk?.let(B64::enc),
        cks?.let(B64::enc), ckr?.let(B64::enc), ns, nr, pn, B64.enc(ad),
        skipped.map { SkippedKey(it.key, B64.enc(it.value.first), it.value.second) },
    )

    companion object {
        const val MAX_SKIP = 1000
        const val MAX_SKIPPED_CACHE = 1000
        const val SKIPPED_KEY_TTL_MS = 7L * 24 * 3600 * 1000
        const val HEADER_LEN = 40

        fun encodeHeader(dh: ByteArray, pn: Long, n: Long): ByteArray = concat(dh, u32be(pn), u32be(n))

        fun decodeHeader(b: ByteArray): Header {
            if (b.size != HEADER_LEN) throw CryptoException("malformed header")
            val bb = ByteBuffer.wrap(b, 32, 8)
            return Header(b.copyOfRange(0, 32), bb.int.toLong() and 0xffffffffL, bb.int.toLong() and 0xffffffffL)
        }

        fun initInitiator(s: Sodium, kdf: Kdf, keys: Keys, sharedKey: ByteArray, remoteRatchetKey: ByteArray, associatedData: ByteArray): DoubleRatchet {
            val r = DoubleRatchet(s, kdf, keys)
            r.dhs = keys.x25519()
            r.dhr = remoteRatchetKey.copyOf()
            val out = kdf.root(sharedKey, s.dh(r.dhs!!.privateKey, r.dhr!!))
            r.rk = out.rootKey; r.cks = out.chainKey
            r.ad = associatedData.copyOf()
            s.wipe(sharedKey)
            return r
        }

        /** Copies the SPK keypair: the ratchet wipes it on its first step, the keystore must keep it. */
        fun initResponder(s: Sodium, kdf: Kdf, keys: Keys, sharedKey: ByteArray, ownRatchetKey: KeyPair, associatedData: ByteArray): DoubleRatchet {
            val r = DoubleRatchet(s, kdf, keys)
            r.dhs = KeyPair(ownRatchetKey.publicKey.copyOf(), ownRatchetKey.privateKey.copyOf())
            r.rk = sharedKey.copyOf()
            r.ad = associatedData.copyOf()
            s.wipe(sharedKey)
            return r
        }

        fun fromState(s: Sodium, kdf: Kdf, keys: Keys, st: RatchetState): DoubleRatchet {
            val r = DoubleRatchet(s, kdf, keys)
            val d = { x: String? -> x?.let(B64::dec) }
            r.dhs = if (st.dhsPub != null) KeyPair(B64.dec(st.dhsPub), B64.dec(st.dhsPriv!!)) else null
            r.dhr = d(st.dhr); r.rk = d(st.rk); r.cks = d(st.cks); r.ckr = d(st.ckr)
            r.ns = st.ns; r.nr = st.nr; r.pn = st.pn; r.ad = B64.dec(st.ad)
            st.skipped.forEach { r.skipped[it.id] = B64.dec(it.mk) to it.ts }
            return r
        }
    }
}

/** Convenience bundle of the protocol components sharing one Sodium instance. */
class Crypto(val sodium: Sodium) {
    val kdf = Kdf(sodium)
    val keys = Keys(sodium)
    val x3dh = X3dh(sodium, kdf, keys)
    fun initiator(sk: ByteArray, remote: ByteArray, ad: ByteArray) = DoubleRatchet.initInitiator(sodium, kdf, keys, sk, remote, ad)
    fun responder(sk: ByteArray, own: KeyPair, ad: ByteArray) = DoubleRatchet.initResponder(sodium, kdf, keys, sk, own, ad)
    fun restore(st: RatchetState) = DoubleRatchet.fromState(sodium, kdf, keys, st)
}
