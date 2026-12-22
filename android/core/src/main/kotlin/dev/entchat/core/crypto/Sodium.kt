package dev.entchat.core.crypto

import com.goterl.lazysodium.LazySodium
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class CryptoException(message: String) : Exception(message)

/**
 * Thin, byte-array wrapper over libsodium (via lazysodium). The same libsodium C library
 * backs the Node server/client (libsodium-wrappers), so every primitive here produces
 * byte-identical results to the JavaScript implementation; the interop test proves it.
 *
 * `LazySodium` is the common base class of LazySodiumAndroid (app) and LazySodiumJava
 * (JVM unit tests); their method signatures are identical, so this file serves both.
 */
class Sodium(private val ls: LazySodium) {

    fun random(n: Int): ByteArray = ls.randomBytesBuf(n)

    /** Best-effort wipe. The JVM may have copied the array (GC compaction); we wipe what we own. */
    fun wipe(vararg arrays: ByteArray?) { for (a in arrays) a?.fill(0) }

    /** Constant-time comparison (MessageDigest.isEqual is constant-time since Java 6u17). */
    fun equal(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    // ---- X25519 -------------------------------------------------------------------------
    fun scalarMultBase(sk: ByteArray): ByteArray {
        val q = ByteArray(32)
        if (!ls.cryptoScalarMultBase(q, sk)) throw CryptoException("scalarmult_base failed")
        return q
    }

    /**
     * X25519 DH. libsodium's crypto_scalarmult returns -1 for an all-zero result
     * (low-order peer point): that is X3DH's required contributory check. We re-check anyway.
     */
    fun dh(sk: ByteArray, pk: ByteArray): ByteArray {
        require(pk.size == 32) { "bad public key length" }
        val q = ByteArray(32)
        if (!ls.cryptoScalarMult(q, sk, pk) || q.all { it == 0.toByte() }) throw CryptoException("DH produced all-zero output (low-order point)")
        return q
    }

    // ---- Ed25519 -------------------------------------------------------------------------
    fun signKeypair(): Pair<ByteArray, ByteArray> {
        val pk = ByteArray(32); val sk = ByteArray(64)
        if (!ls.cryptoSignKeypair(pk, sk)) throw CryptoException("sign_keypair failed")
        return pk to sk
    }

    fun sign(message: ByteArray, sk: ByteArray): ByteArray {
        val sig = ByteArray(64)
        if (!ls.cryptoSignDetached(sig, message, message.size.toLong(), sk)) throw CryptoException("sign failed")
        return sig
    }

    fun verify(sig: ByteArray, message: ByteArray, pk: ByteArray): Boolean =
        sig.size == 64 && pk.size == 32 && ls.cryptoSignVerifyDetached(sig, message, message.size, pk)

    fun edPkToX25519(pk: ByteArray): ByteArray {
        val out = ByteArray(32)
        if (!ls.convertPublicKeyEd25519ToCurve25519(out, pk)) throw CryptoException("invalid Ed25519 public key")
        return out
    }

    fun edSkToX25519(sk: ByteArray): ByteArray {
        val out = ByteArray(32)
        if (!ls.convertSecretKeyEd25519ToCurve25519(out, sk)) throw CryptoException("invalid Ed25519 secret key")
        return out
    }

    // ---- KDFs ------------------------------------------------------------------------------
    /** crypto_kdf_derive_from_key (BLAKE2b): context must be exactly 8 bytes. */
    fun kdfDerive(length: Int, subkeyId: Long, context: String, key: ByteArray): ByteArray {
        val ctx = context.toByteArray(Charsets.US_ASCII)
        require(ctx.size == 8) { "kdf context must be 8 bytes" }
        val out = ByteArray(length)
        if (ls.cryptoKdfDeriveFromKey(out, length, subkeyId, ctx, key) != 0) throw CryptoException("kdf failed")
        return out
    }

    /**
     * HMAC-SHA-256 via the platform JCA (javax.crypto.Mac). Byte-identical to libsodium's
     * crypto_auth_hmacsha256 used on the JS side; JCA's version accepts any key length,
     * which RFC 5869 salts need.
     */
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun genericHash(outLen: Int, input: ByteArray): ByteArray {
        val out = ByteArray(outLen)
        if (!ls.cryptoGenericHash(out, outLen, input, input.size.toLong())) throw CryptoException("generichash failed")
        return out
    }

    // ---- AEADs -------------------------------------------------------------------------------
    fun aeadEncrypt(m: ByteArray, ad: ByteArray, nonce12: ByteArray, key: ByteArray): ByteArray {
        val c = ByteArray(m.size + 16)
        if (!ls.cryptoAeadChaCha20Poly1305IetfEncrypt(c, LongArray(1), m, m.size.toLong(), ad, ad.size.toLong(), null, nonce12, key)) throw CryptoException("aead encrypt failed")
        return c
    }

    fun aeadDecrypt(c: ByteArray, ad: ByteArray, nonce12: ByteArray, key: ByteArray): ByteArray {
        if (c.size < 16) throw CryptoException("message authentication failed")
        val m = ByteArray(c.size - 16)
        if (!ls.cryptoAeadChaCha20Poly1305IetfDecrypt(m, LongArray(1), null, c, c.size.toLong(), ad, ad.size.toLong(), nonce12, key)) throw CryptoException("message authentication failed")
        return m
    }

    fun xAeadEncrypt(m: ByteArray, ad: ByteArray, nonce24: ByteArray, key: ByteArray): ByteArray {
        val c = ByteArray(m.size + 16)
        if (!ls.cryptoAeadXChaCha20Poly1305IetfEncrypt(c, LongArray(1), m, m.size.toLong(), ad, ad.size.toLong(), null, nonce24, key)) throw CryptoException("xaead encrypt failed")
        return c
    }

    fun xAeadDecrypt(c: ByteArray, ad: ByteArray, nonce24: ByteArray, key: ByteArray): ByteArray {
        if (c.size < 16) throw CryptoException("authentication failed")
        val m = ByteArray(c.size - 16)
        if (!ls.cryptoAeadXChaCha20Poly1305IetfDecrypt(m, LongArray(1), null, c, c.size.toLong(), ad, ad.size.toLong(), nonce24, key)) throw CryptoException("authentication failed")
        return m
    }

    // ---- sealed boxes (escrow) --------------------------------------------------------------
    fun seal(m: ByteArray, pk: ByteArray): ByteArray {
        val c = ByteArray(m.size + 48)
        if (!ls.cryptoBoxSeal(c, m, m.size.toLong(), pk)) throw CryptoException("seal failed")
        return c
    }

    fun sealOpen(c: ByteArray, pk: ByteArray, sk: ByteArray): ByteArray {
        val m = ByteArray(c.size - 48)
        if (!ls.cryptoBoxSealOpen(m, c, c.size.toLong(), pk, sk)) throw CryptoException("seal open failed")
        return m
    }
}

fun concat(vararg parts: ByteArray): ByteArray {
    val out = ByteArray(parts.sumOf { it.size })
    var off = 0
    for (p in parts) { p.copyInto(out, off); off += p.size }
    return out
}

fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

fun u32be(v: Long): ByteArray = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

/** base64url without padding — identical to libsodium's URLSAFE_NO_PADDING used by the server. */
object B64 {
    private val enc = java.util.Base64.getUrlEncoder().withoutPadding()
    private val dec = java.util.Base64.getUrlDecoder()
    fun enc(b: ByteArray): String = enc.encodeToString(b)
    fun dec(s: String): ByteArray = dec.decode(s)
}
