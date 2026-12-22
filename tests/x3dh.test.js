'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sodium = require('../src/crypto/sodium');
const keys = require('../src/crypto/keys');
const x3dh = require('../src/crypto/x3dh');

test.before(() => sodium.ready());

function makeBob({ withOpk = true } = {}) {
  const identity = keys.generateIdentityKeyPair();
  const spk = keys.generateSignedPreKey(identity, 1);
  const opks = keys.generateOneTimePreKeys(1, 3);
  const up = keys.bundleForUpload(identity, spk, opks);
  const bundle = { identityKey: up.identityKey, signedPreKey: up.signedPreKey, oneTimePreKey: withOpk ? up.oneTimePreKeys[0] : null };
  const opkMap = new Map(opks.map((k) => [k.keyId, k]));
  const lookup = { signedPreKey: (id) => (id === spk.keyId ? spk : null), oneTimePreKey: (id) => opkMap.get(id) || null };
  return { identity, spk, opkMap, bundle, lookup };
}

for (const withOpk of [true, false]) {
  test(`X3DH: both parties derive the same SK and AD (OPK=${withOpk})`, () => {
    const alice = keys.generateIdentityKeyPair();
    const bob = makeBob({ withOpk });
    const a = x3dh.initiate(alice, bob.bundle);
    const b = x3dh.respond(bob.identity, a.header, bob.lookup);
    assert.deepEqual(a.sharedKey, b.sharedKey);
    assert.deepEqual(a.associatedData, b.associatedData);
    assert.equal(a.header.oneTimePreKeyId, withOpk ? 1 : null);
  });
}

test('X3DH: rejects a signed prekey not signed by the identity key (server MITM)', () => {
  const alice = keys.generateIdentityKeyPair();
  const bob = makeBob();
  const mallory = keys.generateX25519();
  const forged = { ...bob.bundle, signedPreKey: { ...bob.bundle.signedPreKey, publicKey: sodium.b64.enc(mallory.publicKey) } };
  assert.throws(() => x3dh.initiate(alice, forged), /signature verification failed/);
});

test('X3DH: rejects SPK whose key id was swapped (id is signed)', () => {
  const alice = keys.generateIdentityKeyPair();
  const bob = makeBob();
  const forged = { ...bob.bundle, signedPreKey: { ...bob.bundle.signedPreKey, keyId: 99 } };
  assert.throws(() => x3dh.initiate(alice, forged), /signature verification failed/);
});

test('X3DH: replay of initial message fails once the OPK is consumed', () => {
  const alice = keys.generateIdentityKeyPair();
  const bob = makeBob();
  const a = x3dh.initiate(alice, bob.bundle);
  x3dh.respond(bob.identity, a.header, bob.lookup);
  bob.opkMap.delete(a.header.oneTimePreKeyId); // client deletes OPK after first use
  assert.throws(() => x3dh.respond(bob.identity, a.header, bob.lookup), /unavailable/);
});

test('X3DH: rejects low-order (all-zero) ephemeral key', () => {
  const alice = keys.generateIdentityKeyPair();
  const bob = makeBob({ withOpk: false });
  const a = x3dh.initiate(alice, bob.bundle);
  const bad = { ...a.header, ephemeralKey: sodium.b64.enc(new Uint8Array(32)) };
  assert.throws(() => x3dh.respond(bob.identity, bad, bob.lookup));
});

test('X3DH: different identities derive different keys', () => {
  const bob = makeBob({ withOpk: false });
  const a1 = x3dh.initiate(keys.generateIdentityKeyPair(), bob.bundle);
  const a2 = x3dh.initiate(keys.generateIdentityKeyPair(), bob.bundle);
  assert.notDeepEqual(a1.sharedKey, a2.sharedKey);
});

test('safety numbers are symmetric and change with the identity key', () => {
  const a = keys.generateIdentityKeyPair().publicKey;
  const b = keys.generateIdentityKeyPair().publicKey;
  const c = keys.generateIdentityKeyPair().publicKey;
  const ab = keys.safetyNumber('alice', a, 'bob', b);
  assert.equal(ab, keys.safetyNumber('bob', b, 'alice', a));
  assert.match(ab, /^(\d{5} ){11}\d{5}$/);
  assert.notEqual(ab, keys.safetyNumber('alice', a, 'bob', c));
});
