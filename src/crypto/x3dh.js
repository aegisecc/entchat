'use strict';
/**
 * X3DH key agreement (https://signal.org/docs/specifications/x3dh/).
 *
 *   DH1 = DH(IK_A, SPK_B)   mutual authentication (A's identity)
 *   DH2 = DH(EK_A, IK_B)    mutual authentication (B's identity)
 *   DH3 = DH(EK_A, SPK_B)   forward secrecy
 *   DH4 = DH(EK_A, OPK_B)   extra FS / replay resistance, when an OPK was available
 *   SK  = HKDF(F || DH1 || DH2 || DH3 [|| DH4])
 *
 * DH is `crypto_scalarmult` (X25519). libsodium's crypto_scalarmult returns -1 (the JS
 * wrapper throws) when the output is all-zero, i.e. when a peer supplies a low-order
 * point — this is the "contributory behaviour" check X3DH §2.1 requires. We additionally
 * reject all-zero outputs ourselves in case a different binding is swapped in.
 *
 * F = 32 bytes of 0xFF, per spec, for domain separation from XEdDSA usage.
 * AD = Encode(IK_A) || Encode(IK_B) binds both identities into every AEAD tag, so a
 * session cannot be silently re-targeted to a different identity.
 */
const { get, b64, concat, utf8, wipe } = require('./sodium');
const { hkdf } = require('./kdf');
const keys = require('./keys');

const F = new Uint8Array(32).fill(0xff);
const INFO = 'EntChat-X3DH-v1';
const AD_PREFIX = utf8('EntChat-AD-v1');

class X3DHError extends Error {}

function dh(privateKey, publicKey) {
  const out = get().crypto_scalarmult(privateKey, publicKey);
  if (out.every((b) => b === 0)) throw new X3DHError('DH produced all-zero output (low-order point)');
  return out;
}

function deriveSK(dhs) {
  const ikm = concat(F, ...dhs);
  const sk = hkdf(ikm, { salt: new Uint8Array(32), info: INFO, length: 32 });
  wipe(ikm, ...dhs);
  return sk;
}

const associatedData = (ikInitiator, ikResponder) => concat(AD_PREFIX, ikInitiator, ikResponder);

/**
 * Initiator side. `bundle` is the base64 JSON bundle served by the server.
 * Returns the shared key, AD, the responder's SPK public key (initial ratchet key) and
 * the X3DH header the responder needs.
 */
function initiate(identity, bundle) {
  const ikB = b64.dec(bundle.identityKey);
  const spk = {
    keyId: bundle.signedPreKey.keyId,
    publicKey: b64.dec(bundle.signedPreKey.publicKey),
    signature: b64.dec(bundle.signedPreKey.signature),
  };
  // Abort if the SPK isn't signed by the claimed identity: stops a server from injecting
  // its own SPK under a genuine IK. (Substituting the IK itself is caught by TOFU/safety numbers.)
  if (!keys.verifySignedPreKey(ikB, spk)) throw new X3DHError('Signed prekey signature verification failed');

  const ek = keys.generateX25519();
  const ikAdh = keys.identityDhPrivate(identity);
  const ikBdh = keys.identityDhPublic(ikB);
  const dhs = [dh(ikAdh, spk.publicKey), dh(ek.privateKey, ikBdh), dh(ek.privateKey, spk.publicKey)];
  let opkId = null;
  if (bundle.oneTimePreKey) {
    dhs.push(dh(ek.privateKey, b64.dec(bundle.oneTimePreKey.publicKey)));
    opkId = bundle.oneTimePreKey.keyId;
  }
  const sharedKey = deriveSK(dhs);
  const header = {
    identityKey: b64.enc(identity.publicKey),
    ephemeralKey: b64.enc(ek.publicKey),
    signedPreKeyId: spk.keyId,
    oneTimePreKeyId: opkId,
  };
  wipe(ek.privateKey, ikAdh); // EK private is single-use: delete immediately (FS)
  return { sharedKey, associatedData: associatedData(identity.publicKey, ikB), responderRatchetKey: spk.publicKey, header, remoteIdentityKey: ikB };
}

/**
 * Responder side. `lookup` resolves pre-key private material by id:
 *   { signedPreKey(id) -> {publicKey, privateKey}, oneTimePreKey(id) -> {publicKey, privateKey} | null }
 * Caller MUST delete the OPK after a successful first decrypt (one-time use).
 */
function respond(identity, header, lookup) {
  const ikA = b64.dec(header.identityKey);
  const ek = b64.dec(header.ephemeralKey);
  if (ikA.length !== 32 || ek.length !== 32) throw new X3DHError('Malformed X3DH header');
  const spk = lookup.signedPreKey(header.signedPreKeyId);
  if (!spk) throw new X3DHError(`Unknown signed prekey ${header.signedPreKeyId}`);
  let opk = null;
  if (header.oneTimePreKeyId !== null && header.oneTimePreKeyId !== undefined) {
    opk = lookup.oneTimePreKey(header.oneTimePreKeyId);
    // Missing OPK => it was already consumed: this is a replayed initial message.
    if (!opk) throw new X3DHError(`One-time prekey ${header.oneTimePreKeyId} unavailable (consumed or replayed)`);
  }
  const ikBdh = keys.identityDhPrivate(identity);
  const ikAdh = keys.identityDhPublic(ikA);
  const dhs = [dh(spk.privateKey, ikAdh), dh(ikBdh, ek), dh(spk.privateKey, ek)];
  if (opk) dhs.push(dh(opk.privateKey, ek));
  const sharedKey = deriveSK(dhs);
  wipe(ikBdh);
  return { sharedKey, associatedData: associatedData(ikA, identity.publicKey), signedPreKey: spk, remoteIdentityKey: ikA };
}

module.exports = { initiate, respond, X3DHError };
