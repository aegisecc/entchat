'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sodium = require('../src/crypto/sodium');
const { hkdf, kdfChain, kdfRoot } = require('../src/crypto/kdf');

const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (u) => Buffer.from(u).toString('hex');

test.before(() => sodium.ready());

test('HKDF-SHA256 matches RFC 5869 test case 1', () => {
  const okm = hkdf(hex('0b'.repeat(22)), { salt: hex('000102030405060708090a0b0c'), info: hex('f0f1f2f3f4f5f6f7f8f9'), length: 42 });
  assert.equal(toHex(okm), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('HKDF-SHA256 matches RFC 5869 test case 3 (empty salt/info)', () => {
  const okm = hkdf(hex('0b'.repeat(22)), { length: 42 });
  assert.equal(toHex(okm), '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8');
});

test('KDF chain yields distinct, deterministic message and chain keys', () => {
  const ck = new Uint8Array(32).fill(7);
  const a = kdfChain(ck);
  const b = kdfChain(ck);
  assert.deepEqual(a.messageKey, b.messageKey);
  assert.notDeepEqual(a.messageKey, a.chainKey);
  assert.notDeepEqual(a.chainKey, ck);
});

test('KDF root splits into 32-byte root and chain keys', () => {
  const r = kdfRoot(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2));
  assert.equal(r.rootKey.length, 32);
  assert.equal(r.chainKey.length, 32);
  assert.notDeepEqual(r.rootKey, r.chainKey);
});
