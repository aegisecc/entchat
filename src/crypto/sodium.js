'use strict';
/**
 * Single initialisation point for libsodium.
 *
 * We use the *sumo* build of libsodium-wrappers because the standard build omits
 * `crypto_pwhash` (Argon2id), the streaming HMAC-SHA-256 API used for HKDF, and the
 * Ed25519 -> X25519 conversion helpers. All three are required by this design.
 * libsodium is used (rather than Node's `crypto`) because its high-level APIs are
 * misuse-resistant: constant-time comparisons, contributory-behaviour checks on
 * X25519, and AEADs whose decrypt functions fail closed.
 */
const _sodium = require('libsodium-wrappers-sumo');

let sodium = null;

async function ready() {
  if (!sodium) {
    await _sodium.ready;
    sodium = _sodium;
  }
  return sodium;
}

function get() {
  if (!sodium) throw new Error('libsodium not initialised: await ready() first');
  return sodium;
}

const b64 = {
  enc: (u8) => get().to_base64(u8, get().base64_variants.URLSAFE_NO_PADDING),
  dec: (s) => {
    if (typeof s !== 'string') throw new TypeError('expected base64 string');
    return get().from_base64(s, get().base64_variants.URLSAFE_NO_PADDING);
  },
};

/** Best-effort zeroisation. JS cannot guarantee no copies exist, but we wipe what we own. */
function wipe(...arrays) {
  for (const a of arrays) if (a instanceof Uint8Array) get().memzero(a);
}

function concat(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

const utf8 = (s) => new TextEncoder().encode(s);

module.exports = { ready, get, b64, wipe, concat, utf8 };
