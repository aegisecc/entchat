#!/usr/bin/env node
'use strict';
/**
 * Self-contained demo: starts a server on an ephemeral port (in-memory DB, insecure
 * loopback transport), provisions two users, and exchanges E2E-encrypted messages,
 * printing what the server can and cannot see.
 */
const crypto = require('node:crypto');
const sodium = require('../src/crypto/sodium');
const { loadConfig } = require('../src/config');
const { createChatServer } = require('../src/server/index');
const { EncryptedKeyStore } = require('../src/crypto/keystore');
const { ChatClient } = require('../src/client/ChatClient');

(async () => {
  await sodium.ready();
  const config = loadConfig({
    dbFile: ':memory:', allowInsecureTransport: true, nodeEnv: 'development',
    jwtSecret: crypto.randomBytes(32).toString('hex'), totpEncryptionKey: crypto.randomBytes(32).toString('hex'),
    bootstrapAdminUser: 'admin', bootstrapAdminPassword: 'demo-admin-password',
  });
  const srv = await createChatServer(config);
  const { port } = await srv.listen(0, '127.0.0.1');
  const base = `http://127.0.0.1:${port}`;
  const admin = new ChatClient({ baseUrl: base, keystore: await EncryptedKeyStore.open(null, 'x') });
  await admin.login('admin', 'demo-admin-password');

  const mk = async (name) => {
    const pw = `${name}-demo-password`;
    await admin.api('POST', '/admin/users', { username: name, password: pw });
    const c = new ChatClient({ baseUrl: base, keystore: await EncryptedKeyStore.open(null, pw) });
    await c.login(name, pw); await c.setupKeys(); await c.connect();
    return c;
  };
  const alice = await mk('alice'); const bob = await mk('bob');
  bob.on('message', (m) => console.log(`[bob] decrypted from alice: "${m.body}"`));
  alice.on('message', (m) => console.log(`[alice] decrypted from bob: "${m.body}"`));
  alice.on('receipt', (r) => console.log(`[alice] delivery receipt for ${r.id}: ${r.status}`));

  const watch = (fn) => { const orig = srv.svc.messages.store.bind(srv.svc.messages); srv.svc.messages.store = (x) => { fn(x); return orig(x); }; };
  watch((x) => console.log(`[server] stores envelope ${x.envelope.ciphertext.slice(0, 32)}... (x3dh header: ${!!x.envelope.x3dh})`));

  await alice.send(bob.userId, 'Hello Bob - this never touches the server in plaintext.');
  await new Promise((r) => setTimeout(r, 300));
  await bob.send(alice.userId, 'Hi Alice, ratchet advanced.');
  await new Promise((r) => setTimeout(r, 300));
  console.log(`safety number (compare out of band): ${alice.safetyNumber(bob.userId)}`);
  console.log(`audit chain: ${JSON.stringify(srv.svc.audit.verify())}`);
  alice.close(); bob.close(); await srv.close();
})().catch((e) => { console.error(e); process.exit(1); });
