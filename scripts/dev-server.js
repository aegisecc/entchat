#!/usr/bin/env node
'use strict';
/**
 * Local development server for trying the Android app (or any client).
 *  - HTTP/WS on 0.0.0.0:8443 (INSECURE, dev only), persistent DB in ./data/dev.db
 *  - users: admin / dev-admin-password-1, alice / alice-password-1, bob / bob-password-1
 *  - "echobot" (password echobot-password-1) is a live JS client that replies to every
 *    message, so you can test the app with a single phone.
 * Phone over USB (no Wi-Fi/firewall setup):  adb reverse tcp:8443 tcp:8443  -> server URL http://127.0.0.1:8443
 * Phone over Wi-Fi: use http://<laptop LAN IP>:8443 (debug app builds only).
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const sodium = require('../src/crypto/sodium');
const { loadConfig } = require('../src/config');
const { createChatServer } = require('../src/server/index');
const { EncryptedKeyStore } = require('../src/crypto/keystore');
const { ChatClient } = require('../src/client/ChatClient');

const DATA = path.join(__dirname, '..', 'data');
const secretFile = path.join(DATA, 'dev-secrets.json');

(async () => {
  await sodium.ready();
  fs.mkdirSync(DATA, { recursive: true });
  if (!fs.existsSync(secretFile)) {
    fs.writeFileSync(secretFile, JSON.stringify({ jwt: crypto.randomBytes(32).toString('hex'), totp: crypto.randomBytes(32).toString('hex') }), { mode: 0o600 });
  }
  const sec = JSON.parse(fs.readFileSync(secretFile, 'utf8'));
  const config = loadConfig({
    nodeEnv: 'development', port: Number(process.env.PORT || 8443), host: '0.0.0.0',
    dbFile: path.join(DATA, 'dev.db'), allowInsecureTransport: true,
    jwtSecret: sec.jwt, totpEncryptionKey: sec.totp,
    bootstrapAdminUser: 'admin', bootstrapAdminPassword: 'dev-admin-password-1',
  });
  const srv = await createChatServer(config);
  const addr = await srv.listen();
  const base = `http://127.0.0.1:${addr.port}`;

  const admin = new ChatClient({ baseUrl: base, keystore: await EncryptedKeyStore.open(null, 'x') });
  await admin.login('admin', 'dev-admin-password-1');
  for (const u of ['alice', 'bob', 'echobot']) {
    if (!srv.svc.users.byUsername(u)) await admin.api('POST', '/admin/users', { username: u, password: `${u}-password-1` });
  }

  // echobot keeps its keystore on disk so its identity is stable across restarts (no TOFU warnings).
  const ks = await EncryptedKeyStore.open(path.join(DATA, 'echobot.keystore'), 'echobot-password-1');
  const bot = new ChatClient({ baseUrl: base, keystore: ks });
  await bot.login('echobot', 'echobot-password-1');
  if (!bot.identity()) await bot.setupKeys(); else await bot.maintainKeys();
  bot.on('message', (m) => {
    console.log(`[echobot] decrypted "${m.body}" from ${m.from}`);
    setTimeout(() => bot.typing(m.from, true), 200);
    setTimeout(() => bot.send(m.from, `🔁 ${m.body}`).catch((e) => console.error('echo failed', e.message)), 900);
  });
  bot.on('decrypt_error', (e) => console.error('[echobot] decrypt error', e.error.message));
  await bot.connect();

  console.log(`\nEntChat dev server on port ${addr.port} (INSECURE http/ws - dev only)`);
  console.log('Users: alice / alice-password-1 · bob / bob-password-1 · admin / dev-admin-password-1');
  console.log('echobot is online and will echo anything you send it.');
  console.log(`Android over USB: adb reverse tcp:${addr.port} tcp:${addr.port}  then server = http://127.0.0.1:${addr.port}\n`);
  process.on('SIGINT', async () => { bot.close(); await srv.close(); process.exit(0); });
})().catch((e) => { console.error(e); process.exit(1); });
