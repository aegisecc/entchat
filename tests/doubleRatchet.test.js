'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sodium = require('../src/crypto/sodium');
const keys = require('../src/crypto/keys');
const x3dh = require('../src/crypto/x3dh');
const { DoubleRatchet, MAX_SKIP, MAX_SKIPPED_CACHE } = require('../src/crypto/doubleRatchet');

test.before(() => sodium.ready());

const enc = (s) => new TextEncoder().encode(s);
const dec = (u) => new TextDecoder().decode(u);

function pair() {
  const aliceId = keys.generateIdentityKeyPair();
  const bobId = keys.generateIdentityKeyPair();
  const spk = keys.generateSignedPreKey(bobId, 1);
  const up = keys.bundleForUpload(bobId, spk, []);
  const a = x3dh.initiate(aliceId, { ...up, oneTimePreKey: null });
  const b = x3dh.respond(bobId, a.header, { signedPreKey: () => spk, oneTimePreKey: () => null });
  const alice = DoubleRatchet.initInitiator(a.sharedKey, a.responderRatchetKey, a.associatedData);
  const bob = DoubleRatchet.initResponder(b.sharedKey, b.signedPreKey, b.associatedData);
  return { alice, bob, spk };
}

test('round trip in both directions over several ratchet steps', () => {
  const { alice, bob } = pair();
  for (let i = 0; i < 5; i++) {
    const m1 = alice.encrypt(enc(`a${i}`));
    assert.equal(dec(bob.decrypt(m1.header, m1.ciphertext)), `a${i}`);
    const m2 = bob.encrypt(enc(`b${i}`));
    assert.equal(dec(alice.decrypt(m2.header, m2.ciphertext)), `b${i}`);
  }
});

test('responder cannot send before receiving (no sending chain yet)', () => {
  const { bob } = pair();
  assert.throws(() => bob.encrypt(enc('x')), /sending chain/);
});

test('responder initialisation does not wipe the stored SPK private key', () => {
  const { alice, bob, spk } = pair();
  const m = alice.encrypt(enc('hi'));
  bob.decrypt(m.header, m.ciphertext);
  assert.ok(spk.privateKey.some((b) => b !== 0));
});

test('out-of-order and dropped messages are handled via skipped keys', () => {
  const { alice, bob } = pair();
  const ms = [0, 1, 2, 3, 4].map((i) => alice.encrypt(enc(`m${i}`)));
  assert.equal(dec(bob.decrypt(ms[3].header, ms[3].ciphertext)), 'm3');
  assert.equal(bob.skipped.size, 3);
  assert.equal(dec(bob.decrypt(ms[0].header, ms[0].ciphertext)), 'm0');
  // Bob replies -> DH ratchet; then Alice sends more; then a delayed old-chain message arrives
  const r = bob.encrypt(enc('reply'));
  alice.decrypt(r.header, r.ciphertext);
  const late = alice.encrypt(enc('new-chain'));
  assert.equal(dec(bob.decrypt(late.header, late.ciphertext)), 'new-chain');
  assert.equal(dec(bob.decrypt(ms[2].header, ms[2].ciphertext)), 'm2');
  assert.equal(dec(bob.decrypt(ms[4].header, ms[4].ciphertext)), 'm4');
  assert.equal(bob.skipped.size, 1); // m1 still pending
});

test('forward secrecy: a delivered message cannot be decrypted again (replay)', () => {
  const { alice, bob } = pair();
  const m = alice.encrypt(enc('once'));
  bob.decrypt(m.header, m.ciphertext);
  assert.throws(() => bob.decrypt(m.header, m.ciphertext), /authentication failed/);
  const skippedVictim = alice.encrypt(enc('x'));
  const after = alice.encrypt(enc('y'));
  bob.decrypt(after.header, after.ciphertext);
  bob.decrypt(skippedVictim.header, skippedVictim.ciphertext); // consumes cached key
  assert.throws(() => bob.decrypt(skippedVictim.header, skippedVictim.ciphertext));
});

test('forward secrecy: stolen current state cannot decrypt earlier ciphertexts', () => {
  const { alice, bob } = pair();
  const old = alice.encrypt(enc('secret-past'));
  bob.decrypt(old.header, old.ciphertext);
  const r = bob.encrypt(enc('r')); alice.decrypt(r.header, r.ciphertext);
  const stolen = DoubleRatchet.fromJSON(JSON.parse(JSON.stringify(bob.toJSON())));
  assert.throws(() => stolen.decrypt(old.header, old.ciphertext));
});

test('break-in recovery: stolen state loses access once a post-compromise DH ratchet completes', () => {
  const { alice, bob } = pair();
  const m0 = alice.encrypt(enc('0')); bob.decrypt(m0.header, m0.ciphertext);
  // Attacker copies Bob's full state, INCLUDING his current ratchet private key.
  const stolen = bob.clone();

  // Healing is not instant: Bob's current ratchet keypair is compromised, so messages
  // that depend on it remain readable by a passive attacker who tracks the session.
  const m1 = alice.encrypt(enc('1'));
  assert.equal(dec(stolen.decrypt(m1.header, m1.ciphertext)), '1');
  bob.decrypt(m1.header, m1.ciphertext);
  const r1 = bob.encrypt(enc('r1')); alice.decrypt(r1.header, r1.ciphertext);
  const m2 = alice.encrypt(enc('2'));
  assert.equal(dec(stolen.decrypt(m2.header, m2.ciphertext)), '2', 'still readable: uses compromised ratchet key');
  bob.decrypt(m2.header, m2.ciphertext);

  // Bob has now generated a FRESH ratchet keypair the attacker never saw. After this
  // round trip the root key absorbs DH(fresh_bob, fresh_alice): attacker is locked out.
  const r2 = bob.encrypt(enc('r2')); alice.decrypt(r2.header, r2.ciphertext);
  const m3 = alice.encrypt(enc('post-compromise'));
  assert.equal(dec(bob.decrypt(m3.header, m3.ciphertext)), 'post-compromise');
  assert.throws(() => stolen.decrypt(m3.header, m3.ciphertext), 'attacker cannot read Alice->Bob after healing');
});

test('tampered ciphertext or header is rejected and does NOT mutate state', () => {
  const { alice, bob } = pair();
  const m = alice.encrypt(enc('hello'));
  const before = JSON.stringify(bob.toJSON());
  const badCt = m.ciphertext.slice(); badCt[0] ^= 1;
  assert.throws(() => bob.decrypt(m.header, badCt), /authentication failed/);
  const badHdr = m.header.slice(); badHdr[39] = 5; // claim n=5 -> would skip keys
  assert.throws(() => bob.decrypt(badHdr, m.ciphertext));
  assert.equal(JSON.stringify(bob.toJSON()), before);
  assert.equal(dec(bob.decrypt(m.header, m.ciphertext)), 'hello');
});

test(`skip limit: refuses to skip more than MAX_SKIP (${MAX_SKIP}) keys`, () => {
  const { alice, bob } = pair();
  const m = alice.encrypt(enc('x'));
  const hdr = m.header.slice();
  new DataView(hdr.buffer).setUint32(36, MAX_SKIP + 5);
  assert.throws(() => bob.decrypt(hdr, m.ciphertext), /refusing to skip/);
  assert.equal(bob.skipped.size, 0);
});

test(`skipped-key cache is capped at ${MAX_SKIPPED_CACHE} entries per session`, () => {
  const { alice, bob } = pair();
  const first = alice.encrypt(enc('first'));
  bob.decrypt(first.header, first.ciphertext);
  // Two chains of ~900 skipped each: total would be 1800 without the cap.
  for (let round = 0; round < 2; round++) {
    for (let i = 0; i < 900; i++) alice.encrypt(enc('skip'));
    const m = alice.encrypt(enc('land'));
    bob.decrypt(m.header, m.ciphertext);
    const r = bob.encrypt(enc('r')); alice.decrypt(r.header, r.ciphertext);
  }
  assert.ok(bob.skipped.size <= MAX_SKIPPED_CACHE, `cache size ${bob.skipped.size}`);
});

test('serialisation round trip preserves a working session', () => {
  const { alice, bob } = pair();
  const m = alice.encrypt(enc('a'));
  const restored = DoubleRatchet.fromJSON(JSON.parse(JSON.stringify(bob.toJSON())));
  assert.equal(dec(restored.decrypt(m.header, m.ciphertext)), 'a');
});

test('identical plaintexts produce different ciphertexts (unique message keys)', () => {
  const { alice } = pair();
  const a = alice.encrypt(enc('same'));
  const b = alice.encrypt(enc('same'));
  assert.notDeepEqual(a.ciphertext, b.ciphertext);
});
