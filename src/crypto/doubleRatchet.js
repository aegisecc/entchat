'use strict';
/**
 * Double Ratchet (https://signal.org/docs/specifications/doubleratchet/), without header
 * encryption.
 *
 * Primitive choices:
 *  - DH ratchet: X25519 (`crypto_scalarmult`) with a fresh keypair per ratchet step.
 *    Each step mixes a new DH output into the root key, which gives *break-in recovery*:
 *    an attacker who steals the state loses access once both parties have ratcheted
 *    with keys generated after the compromise.
 *  - Root KDF: HKDF-SHA-256 (kdf.kdfRoot) - must absorb new DH input.
 *  - Chain KDF: crypto_kdf_derive_from_key (BLAKE2b PRF, kdf.kdfChain). Chain keys are
 *    overwritten and message keys wiped after use, giving *forward secrecy*.
 *  - AEAD: `crypto_aead_chacha20poly1305_ietf`. Chosen over AES-GCM because it is
 *    constant-time in software on every platform (no AES-NI dependency) and is the
 *    libsodium-recommended IETF AEAD. Each message key is used for exactly one message;
 *    we expand it with HKDF into (32-byte key || 12-byte nonce), so the nonce is unique by
 *    construction and no RNG failure can cause nonce reuse.
 *  - AD = X3DH AD || header bytes, so the header (ratchet key, counters) is authenticated.
 *
 * State changes in `decrypt` are transactional: we work on a clone and only commit after
 * the AEAD tag verifies. Otherwise a forged message could advance/corrupt the ratchet
 * (a trivial DoS) or fill the skipped-key cache.
 */
const { get, b64, concat, wipe } = require('./sodium');
const { kdfChain, kdfRoot, hkdf } = require('./kdf');
const { generateX25519 } = require('./keys');

// Max keys skipped within a single chain step, and max cached skipped keys per session.
// Both bound memory/CPU an attacker (or the server) can force us to spend.
const MAX_SKIP = 1000;
const MAX_SKIPPED_CACHE = 1000;
// Skipped keys also expire: a message delayed longer than this is undecryptable, which
// bounds how long a would-be FS-violating cached key lives on disk.
const SKIPPED_KEY_TTL_MS = 7 * 24 * 3600 * 1000;
const HEADER_LEN = 40; // dh(32) || pn(u32) || n(u32)

class RatchetError extends Error {}

function dh(priv, pub) {
  const out = get().crypto_scalarmult(priv, pub);
  if (out.every((b) => b === 0)) throw new RatchetError('low-order ratchet public key');
  return out;
}

function encodeHeader({ dh: dhPub, pn, n }) {
  const out = new Uint8Array(HEADER_LEN);
  out.set(dhPub, 0);
  const v = new DataView(out.buffer);
  v.setUint32(32, pn);
  v.setUint32(36, n);
  return out;
}

function decodeHeader(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== HEADER_LEN) throw new RatchetError('malformed header');
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { dh: bytes.slice(0, 32), pn: v.getUint32(32), n: v.getUint32(36) };
}

function messageCipherKeys(mk) {
  const okm = hkdf(mk, { info: 'EntChat-MessageKey-v1', length: 44 });
  return { key: okm.slice(0, 32), nonce: okm.slice(32, 44), _okm: okm };
}

function aeadEncrypt(mk, plaintext, ad) {
  const { key, nonce, _okm } = messageCipherKeys(mk);
  try {
    return get().crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, ad, null, nonce, key);
  } finally { wipe(key, nonce, _okm); }
}

function aeadDecrypt(mk, ciphertext, ad) {
  const { key, nonce, _okm } = messageCipherKeys(mk);
  try {
    return get().crypto_aead_chacha20poly1305_ietf_decrypt(null, ciphertext, ad, nonce, key);
  } catch {
    throw new RatchetError('message authentication failed');
  } finally { wipe(key, nonce, _okm); }
}

const skippedId = (dhPub, n) => `${b64.enc(dhPub)}:${n}`;

class DoubleRatchet {
  constructor() {
    this.DHs = null; this.DHr = null; this.RK = null; this.CKs = null; this.CKr = null;
    this.Ns = 0; this.Nr = 0; this.PN = 0;
    this.skipped = new Map(); // id -> { mk, ts }   (insertion order = age, for FIFO eviction)
    this.AD = null;
  }

  /** Alice (X3DH initiator): performs the first DH ratchet step against Bob's SPK. */
  static initInitiator(sharedKey, remoteRatchetKey, associatedData) {
    const r = new DoubleRatchet();
    r.DHs = generateX25519();
    r.DHr = remoteRatchetKey.slice();
    const out = kdfRoot(sharedKey, dh(r.DHs.privateKey, r.DHr));
    r.RK = out.rootKey; r.CKs = out.chainKey;
    r.AD = associatedData.slice();
    wipe(sharedKey);
    return r;
  }

  /** Bob (X3DH responder): his SPK keypair is the initial ratchet keypair. */
  static initResponder(sharedKey, ownRatchetKeyPair, associatedData) {
    const r = new DoubleRatchet();
    // Copy: the ratchet wipes DHs.privateKey on its next step and must not destroy the
    // SPK still stored in the keystore for other initiators.
    r.DHs = { publicKey: ownRatchetKeyPair.publicKey.slice(), privateKey: ownRatchetKeyPair.privateKey.slice() };
    r.RK = sharedKey.slice();
    r.AD = associatedData.slice();
    wipe(sharedKey);
    return r;
  }

  encrypt(plaintext) {
    if (!this.CKs) throw new RatchetError('sending chain not initialised (await a reply)');
    const { chainKey, messageKey } = kdfChain(this.CKs);
    wipe(this.CKs);
    this.CKs = chainKey;
    const header = encodeHeader({ dh: this.DHs.publicKey, pn: this.PN, n: this.Ns });
    this.Ns += 1;
    const ct = aeadEncrypt(messageKey, plaintext, concat(this.AD, header));
    wipe(messageKey); // forward secrecy: the key exists only for this call
    return { header, ciphertext: ct };
  }

  /** Transactional decrypt: returns plaintext and mutates `this` only on success. */
  decrypt(headerBytes, ciphertext) {
    const header = decodeHeader(headerBytes);
    const ad = concat(this.AD, headerBytes);
    this._expireSkipped();

    const sid = skippedId(header.dh, header.n);
    const cached = this.skipped.get(sid);
    if (cached) {
      const pt = aeadDecrypt(cached.mk, ciphertext, ad);
      wipe(cached.mk);
      this.skipped.delete(sid);
      return pt;
    }

    const next = this.clone();
    if (!next.DHr || !get().memcmp(header.dh, next.DHr)) {
      next._skip(header.pn);
      next._dhRatchet(header);
    }
    next._skip(header.n);
    const { chainKey, messageKey } = kdfChain(next.CKr);
    wipe(next.CKr);
    next.CKr = chainKey;
    next.Nr += 1;
    const pt = aeadDecrypt(messageKey, ciphertext, ad); // throws -> `next` discarded
    wipe(messageKey);
    this._commit(next);
    return pt;
  }

  _skip(until) {
    if (!this.CKr) return;
    if (until < this.Nr) return; // old message; its key was either cached or is gone
    if (until - this.Nr > MAX_SKIP) throw new RatchetError(`refusing to skip ${until - this.Nr} messages (max ${MAX_SKIP})`);
    while (this.Nr < until) {
      const { chainKey, messageKey } = kdfChain(this.CKr);
      wipe(this.CKr);
      this.CKr = chainKey;
      this.skipped.set(skippedId(this.DHr, this.Nr), { mk: messageKey, ts: Date.now() });
      this.Nr += 1;
      // Bound total cache size: evict oldest (FIFO). Evicted messages become undecryptable.
      while (this.skipped.size > MAX_SKIPPED_CACHE) {
        const [oldest, v] = this.skipped.entries().next().value;
        wipe(v.mk);
        this.skipped.delete(oldest);
      }
    }
  }

  _dhRatchet(header) {
    this.PN = this.Ns; this.Ns = 0; this.Nr = 0;
    this.DHr = header.dh.slice();
    let out = kdfRoot(this.RK, dh(this.DHs.privateKey, this.DHr));
    wipe(this.RK); this.RK = out.rootKey;
    if (this.CKr) wipe(this.CKr);
    this.CKr = out.chainKey;
    wipe(this.DHs.privateKey); // old ratchet private key is never needed again
    this.DHs = generateX25519();
    out = kdfRoot(this.RK, dh(this.DHs.privateKey, this.DHr));
    wipe(this.RK); this.RK = out.rootKey;
    if (this.CKs) wipe(this.CKs);
    this.CKs = out.chainKey;
  }

  _expireSkipped(now = Date.now()) {
    for (const [k, v] of this.skipped) {
      if (now - v.ts > SKIPPED_KEY_TTL_MS) { wipe(v.mk); this.skipped.delete(k); }
    }
  }

  clone() { return DoubleRatchet.fromJSON(this.toJSON()); }

  _commit(next) {
    // Wipe superseded secrets in `this` that `next` no longer references.
    // `next` is a deep copy, so every old buffer here is now garbage holding secrets.
    for (const v of this.skipped.values()) wipe(v.mk);
    wipe(this.RK, this.CKs, this.CKr, this.DHs && this.DHs.privateKey);
    Object.assign(this, next);
  }

  toJSON() {
    const e = (u) => (u ? b64.enc(u) : null);
    return {
      v: 1,
      DHs: this.DHs ? { publicKey: e(this.DHs.publicKey), privateKey: e(this.DHs.privateKey) } : null,
      DHr: e(this.DHr), RK: e(this.RK), CKs: e(this.CKs), CKr: e(this.CKr),
      Ns: this.Ns, Nr: this.Nr, PN: this.PN, AD: e(this.AD),
      skipped: [...this.skipped].map(([k, v]) => [k, e(v.mk), v.ts]),
    };
  }

  static fromJSON(j) {
    const d = (s) => (s ? b64.dec(s) : null);
    const r = new DoubleRatchet();
    r.DHs = j.DHs ? { publicKey: d(j.DHs.publicKey), privateKey: d(j.DHs.privateKey) } : null;
    r.DHr = d(j.DHr); r.RK = d(j.RK); r.CKs = d(j.CKs); r.CKr = d(j.CKr);
    r.Ns = j.Ns; r.Nr = j.Nr; r.PN = j.PN; r.AD = d(j.AD);
    r.skipped = new Map(j.skipped.map(([k, mk, ts]) => [k, { mk: d(mk), ts }]));
    return r;
  }
}

module.exports = { DoubleRatchet, RatchetError, encodeHeader, decodeHeader, MAX_SKIP, MAX_SKIPPED_CACHE, HEADER_LEN };
