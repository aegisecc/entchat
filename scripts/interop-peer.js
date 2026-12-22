#!/usr/bin/env node
'use strict';
/**
 * Interop peer for the Android/Kotlin test-suite (android/core InteropTest).
 * Starts an in-memory server, provisions users, runs two JS clients that echo messages,
 * prints one JSON line (connection info + cross-implementation crypto vectors), and
 * keeps running until stdin closes.
 *   - jsbob echoes every message as "echo: <body>"; on "please-initiate" it makes jscarol
 *     open a brand-new X3DH session to the sender (exercises the Kotlin responder path).
 *   - jscarol echoes too.
 */
const sodium = require('../src/crypto/sodium');
const keys = require('../src/crypto/keys');
const x3dh = require('../src/crypto/x3dh');
const { kdfChain, hkdf } = require('../src/crypto/kdf');
const { DoubleRatchet } = require('../src/crypto/doubleRatchet');
const { startServer, makeUser, makeClient } = require('../tests/helpers');

(async () => {
  await sodium.ready();
  const srv = await startServer();
  const bob = await makeClient(srv, 'jsbob');
  const carol = await makeClient(srv, 'jscarol');
  const alice = await makeUser(srv, 'ktalice');
  const echo = (c) => c.on('message', (m) => {
    c.send(m.from, `echo: ${m.body}`).catch(() => {});
    if (c === bob && m.body === 'please-initiate') carol.send(m.from, 'hello from carol').catch(() => {});
  });
  echo(bob); echo(carol);

  // Static vectors: Kotlin must reproduce these byte-for-byte.
  const e = sodium.b64.enc;
  const ck = new Uint8Array(32).fill(7);
  const chain = kdfChain(ck);
  const ikA = new Uint8Array(32).fill(1); const ikB = new Uint8Array(32).fill(2);
  // Responder vector: JS initiates X3DH + encrypts; Kotlin must respond + decrypt.
  const bobId = keys.generateIdentityKeyPair();
  const spk = keys.generateSignedPreKey(bobId, 5);
  const [opk] = keys.generateOneTimePreKeys(9, 1);
  const up = keys.bundleForUpload(bobId, spk, [opk]);
  const init = x3dh.initiate(keys.generateIdentityKeyPair(), { ...up, oneTimePreKey: up.oneTimePreKeys[0] });
  const ratchet = DoubleRatchet.initInitiator(init.sharedKey, init.responderRatchetKey, init.associatedData);
  const msg = ratchet.encrypt(new TextEncoder().encode('vector message from JS'));

  const out = {
    baseUrl: srv.baseUrl,
    kotlinUser: { username: 'ktalice', password: alice.password },
    bob: bob.userId, carol: carol.userId,
    vectors: {
      chainKey: e(ck), mk: e(chain.messageKey), nextCk: e(chain.chainKey),
      hkdfMsg: e(hkdf(ck, { info: 'EntChat-MessageKey-v1', length: 44 })),
      safety: { a: 'alice', ikA: e(ikA), b: 'bob', ikB: e(ikB), number: keys.safetyNumber('alice', ikA, 'bob', ikB) },
      responder: {
        identity: { publicKey: e(bobId.publicKey), privateKey: e(bobId.privateKey) },
        spk: { keyId: 5, publicKey: e(spk.publicKey), privateKey: e(spk.privateKey) },
        opk: { keyId: 9, publicKey: e(opk.publicKey), privateKey: e(opk.privateKey) },
        x3dh: init.header, header: e(msg.header), ciphertext: e(msg.ciphertext), plaintext: 'vector message from JS',
      },
    },
  };
  process.stdout.write(`${JSON.stringify(out)}\n`);
  process.stdin.resume();
  process.stdin.on('end', async () => { bob.close(); carol.close(); await srv.close(); process.exit(0); });
})().catch((err) => { console.error(err); process.exit(1); });
