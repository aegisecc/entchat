'use strict';
/**
 * Long-term and pre-key material for X3DH.
 *
 * Identity key (IK): an **Ed25519** signing keypair. X3DH needs the identity key both to
 * *sign* the signed prekey and to take part in *Diffie-Hellman*. Signal solves this with
 * XEdDSA (sign with an X25519 key); libsodium instead offers the birationally-equivalent
 * conversion `crypto_sign_ed25519_{pk,sk}_to_curve25519`, which lets one Ed25519 key be
 * used for both roles. Using one key in two protocols is safe here because the signature
 * and DH operations are on different encodings and every signed message is
 * domain-separated (see SPK_SIGNATURE_PREFIX). This is the approach used by e.g. libsodium
 * docs and several audited X3DH implementations.
 *
 * Signed prekey (SPK) and one-time prekeys (OPK): raw X25519 keypairs. We generate the
 * private scalar with `randombytes_buf` and derive the public key with
 * `crypto_scalarmult_base`; libsodium clamps the scalar internally.
 */
const { get, b64, concat, utf8 } = require('./sodium');

const SPK_SIGNATURE_PREFIX = utf8('EntChat-SignedPreKey-v1:');
const SPK_ROTATION_MS = 7 * 24 * 3600 * 1000; // rotate every 7 days (spec)
const SPK_RETENTION_MS = 30 * 24 * 3600 * 1000; // keep old SPK private key for late prekey messages
const OPK_BATCH = 100;
const OPK_LOW_WATERMARK = 10;

function generateX25519() {
  const s = get();
  const privateKey = s.randombytes_buf(32);
  const publicKey = s.crypto_scalarmult_base(privateKey);
  return { publicKey, privateKey };
}

function generateIdentityKeyPair() {
  const { publicKey, privateKey } = get().crypto_sign_keypair();
  return { publicKey, privateKey };
}

/** X25519 views of an Ed25519 identity, used for the DH legs of X3DH. */
function identityDhPrivate(identity) { return get().crypto_sign_ed25519_sk_to_curve25519(identity.privateKey); }
function identityDhPublic(identityPublic) { return get().crypto_sign_ed25519_pk_to_curve25519(identityPublic); }

function spkSignedMessage(keyId, publicKey) {
  // keyId is bound into the signature so a server cannot swap SPK ids to confuse lookups.
  const id = new Uint8Array(4);
  new DataView(id.buffer).setUint32(0, keyId);
  return concat(SPK_SIGNATURE_PREFIX, id, publicKey);
}

function generateSignedPreKey(identity, keyId) {
  const kp = generateX25519();
  const signature = get().crypto_sign_detached(spkSignedMessage(keyId, kp.publicKey), identity.privateKey);
  return { keyId, ...kp, signature, createdAt: Date.now() };
}

function verifySignedPreKey(identityPublic, { keyId, publicKey, signature }) {
  try {
    return get().crypto_sign_verify_detached(signature, spkSignedMessage(keyId, publicKey), identityPublic);
  } catch {
    return false;
  }
}

function generateOneTimePreKeys(startId, count = OPK_BATCH) {
  const out = [];
  for (let i = 0; i < count; i++) out.push({ keyId: startId + i, ...generateX25519() });
  return out;
}

/**
 * Safety number for out-of-band identity verification (defeats key-substitution MITM by
 * a malicious server). Each side's half: 5200 iterations of BLAKE2b-512 over
 * (version || IK || userId) — iteration count mirrors Signal's to make second-preimage
 * search on the 30-digit display costly. Halves are sorted so both users see the same
 * 60 digits.
 */
function fingerprintHalf(userId, identityPublic) {
  const s = get();
  let h = s.crypto_generichash(64, concat(utf8('EntChat-Fingerprint-v1'), identityPublic, utf8(userId)));
  for (let i = 0; i < 5200; i++) h = s.crypto_generichash(64, concat(h, identityPublic));
  let digits = '';
  for (let i = 0; i < 6; i++) {
    const chunk = h.subarray(i * 5, i * 5 + 5);
    const n = chunk.reduce((acc, b) => acc * 256 + b, 0) % 100000;
    digits += String(n).padStart(5, '0');
  }
  return digits;
}

function safetyNumber(userA, ikA, userB, ikB) {
  const halves = [[userA, fingerprintHalf(userA, ikA)], [userB, fingerprintHalf(userB, ikB)]]
    .sort((x, y) => (x[0] < y[0] ? -1 : 1)).map((h) => h[1]);
  return halves.join('').match(/.{5}/g).join(' ');
}

const pub = {
  bundleForUpload(identity, spk, opks) {
    return {
      identityKey: b64.enc(identity.publicKey),
      signedPreKey: { keyId: spk.keyId, publicKey: b64.enc(spk.publicKey), signature: b64.enc(spk.signature) },
      oneTimePreKeys: opks.map((k) => ({ keyId: k.keyId, publicKey: b64.enc(k.publicKey) })),
    };
  },
};

module.exports = {
  generateX25519, generateIdentityKeyPair, generateSignedPreKey, verifySignedPreKey,
  generateOneTimePreKeys, identityDhPrivate, identityDhPublic, safetyNumber, fingerprintHalf,
  bundleForUpload: pub.bundleForUpload,
  SPK_ROTATION_MS, SPK_RETENTION_MS, OPK_BATCH, OPK_LOW_WATERMARK,
};
