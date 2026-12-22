'use strict';
/** Strict input validation for untrusted client data (public keys, envelopes). */
const { b64 } = require('../crypto/sodium');
const { HEADER_LEN } = require('../crypto/doubleRatchet');

class ValidationError extends Error { constructor(m) { super(m); this.status = 400; this.code = 'bad_request'; } }

function bytes(v, len, name) {
  let u;
  try { u = b64.dec(v); } catch { throw new ValidationError(`${name}: invalid base64url`); }
  if (len !== undefined && u.length !== len) throw new ValidationError(`${name}: expected ${len} bytes`);
  return u;
}
function keyId(v, name) {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new ValidationError(`${name}: invalid key id`);
  return v;
}
function spk(o) {
  if (!o || typeof o !== 'object') throw new ValidationError('signedPreKey required');
  return { keyId: keyId(o.keyId, 'signedPreKey.keyId'), publicKey: bytes(o.publicKey, 32, 'signedPreKey.publicKey'), signature: bytes(o.signature, 64, 'signedPreKey.signature') };
}
function opks(list, max) {
  if (!Array.isArray(list) || list.length > max) throw new ValidationError(`oneTimePreKeys must be an array of <= ${max}`);
  return list.map((k, i) => { keyId(k.keyId, `oneTimePreKeys[${i}].keyId`); bytes(k.publicKey, 32, `oneTimePreKeys[${i}].publicKey`); return { keyId: k.keyId, publicKey: k.publicKey }; });
}

const MAX_CIPHERTEXT_B64 = 48 * 1024;
function envelope(e) {
  if (!e || typeof e !== 'object') throw new ValidationError('envelope required');
  bytes(e.header, HEADER_LEN, 'envelope.header');
  if (typeof e.ciphertext !== 'string' || e.ciphertext.length > MAX_CIPHERTEXT_B64) throw new ValidationError('envelope.ciphertext too large');
  bytes(e.ciphertext, undefined, 'envelope.ciphertext');
  const out = { v: 1, header: e.header, ciphertext: e.ciphertext };
  if (e.x3dh) {
    bytes(e.x3dh.identityKey, 32, 'x3dh.identityKey');
    bytes(e.x3dh.ephemeralKey, 32, 'x3dh.ephemeralKey');
    keyId(e.x3dh.signedPreKeyId, 'x3dh.signedPreKeyId');
    if (e.x3dh.oneTimePreKeyId !== null) keyId(e.x3dh.oneTimePreKeyId, 'x3dh.oneTimePreKeyId');
    out.x3dh = { identityKey: e.x3dh.identityKey, ephemeralKey: e.x3dh.ephemeralKey, signedPreKeyId: e.x3dh.signedPreKeyId, oneTimePreKeyId: e.x3dh.oneTimePreKeyId };
  }
  return out; // unknown fields are dropped, never stored
}

const uuidish = (v, name) => { if (typeof v !== 'string' || !/^[A-Za-z0-9-]{8,64}$/.test(v)) throw new ValidationError(`${name}: invalid id`); return v; };

module.exports = { ValidationError, bytes, keyId, spk, opks, envelope, uuidish };
