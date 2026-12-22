'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const sodium = require('../src/crypto/sodium');
const { EncryptedKeyStore } = require('../src/crypto/keystore');

const FAST = { opslimit: 2, memlimit: 64 * 1024 * 1024 };
test.before(() => sodium.ready());

test('keystore round trip with correct password; rejects wrong password', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-'));
  const file = path.join(dir, 'ks.json');
  const ks = await EncryptedKeyStore.open(file, 'correct horse battery', { kdf: FAST });
  ks.set('identity', { secret: 'abc' });
  ks.save();
  const onDisk = fs.readFileSync(file, 'utf8');
  assert.ok(!onDisk.includes('abc'), 'plaintext must not appear on disk');
  const re = await EncryptedKeyStore.open(file, 'correct horse battery');
  assert.deepEqual(re.get('identity'), { secret: 'abc' });
  await assert.rejects(EncryptedKeyStore.open(file, 'wrong password'), /wrong password/);
});

test('keystore rejects tampered KDF parameters (downgrade) via authenticated header', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-'));
  const file = path.join(dir, 'ks.json');
  const ks = await EncryptedKeyStore.open(file, 'pw-123456789', { kdf: { opslimit: 3, memlimit: FAST.memlimit } });
  ks.set('x', 1); ks.save();
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  raw.kdf.opslimit = 2;
  fs.writeFileSync(file, JSON.stringify(raw));
  await assert.rejects(EncryptedKeyStore.open(file, 'pw-123456789'));
});

test('keystore refuses Argon2id parameters below the INTERACTIVE floor', async () => {
  await assert.rejects(EncryptedKeyStore.open(null, 'pw', { kdf: { opslimit: 1, memlimit: 1024 } }), /below/);
});
