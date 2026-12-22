'use strict';
/**
 * Key derivation functions.
 *
 * - `hkdf`   : RFC 5869 HKDF-SHA-256, built on libsodium's streaming HMAC-SHA-256
 *              (`crypto_auth_hmacsha256_init/update/final`, which accepts keys of any
 *              length — needed for RFC salts). The libsodium-wrappers build we ship does
 *              not expose `crypto_kdf_hkdf_sha256_*`, so we implement the ~15 lines of
 *              HKDF ourselves and pin it with the RFC 5869 test vectors (tests/kdf.test.js).
 *              HKDF is used wherever we must *mix new input keying material* into a key:
 *              X3DH (combining 3-4 DH outputs) and the root-key ratchet (KDF_RK).
 *
 * - `kdfChain`: the symmetric-key ratchet step (KDF_CK). Here there is no new input
 *              material, we only need two independent PRF outputs from the chain key,
 *              so we use libsodium's `crypto_kdf_derive_from_key` (BLAKE2b keyed with the
 *              chain key, with distinct subkey ids + an 8-byte context for domain
 *              separation). This is exactly the PRF-chain construction the Double Ratchet
 *              spec requires (§5.2 recommends HMAC; any secure PRF satisfies the proof).
 */
const { get, concat, utf8, wipe } = require('./sodium');

const HASH_LEN = 32;

function hmacSha256(key, data) {
  const s = get();
  const st = s.crypto_auth_hmacsha256_init(key);
  s.crypto_auth_hmacsha256_update(st, data);
  return s.crypto_auth_hmacsha256_final(st);
}

function hkdf(ikm, { salt, info = '', length = 32 } = {}) {
  if (length > 255 * HASH_LEN) throw new RangeError('HKDF output too long');
  const saltBytes = salt && salt.length ? salt : new Uint8Array(HASH_LEN);
  const infoBytes = typeof info === 'string' ? utf8(info) : info;
  const prk = hmacSha256(saltBytes, ikm); // extract
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let off = 0;
  for (let i = 1; off < length; i++) { // expand
    const t = hmacSha256(prk, concat(prev, infoBytes, Uint8Array.of(i)));
    out.set(t.subarray(0, Math.min(HASH_LEN, length - off)), off);
    off += HASH_LEN;
    wipe(prev);
    prev = t;
  }
  wipe(prk, prev);
  return out;
}

// 8-byte contexts required by crypto_kdf_derive_from_key. Distinct contexts + ids give
// domain separation between the message key and the next chain key.
const CK_CONTEXT = 'EChatCK1';
const MK_SUBKEY_ID = 1;
const CK_SUBKEY_ID = 2;

/** KDF_CK: chainKey -> (nextChainKey, messageKey). Caller must wipe the old chain key. */
function kdfChain(chainKey) {
  const s = get();
  const messageKey = s.crypto_kdf_derive_from_key(32, MK_SUBKEY_ID, CK_CONTEXT, chainKey);
  const nextChainKey = s.crypto_kdf_derive_from_key(32, CK_SUBKEY_ID, CK_CONTEXT, chainKey);
  return { chainKey: nextChainKey, messageKey };
}

/** KDF_RK: (rootKey, dhOutput) -> (nextRootKey, chainKey). Root key acts as HKDF salt (spec §5.2). */
function kdfRoot(rootKey, dhOut) {
  const okm = hkdf(dhOut, { salt: rootKey, info: 'EntChat-DoubleRatchet-Root-v1', length: 64 });
  const res = { rootKey: okm.slice(0, 32), chainKey: okm.slice(32, 64) };
  wipe(okm);
  return res;
}

module.exports = { hkdf, hmacSha256, kdfChain, kdfRoot };
