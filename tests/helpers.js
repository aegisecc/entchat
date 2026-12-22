'use strict';
const crypto = require('node:crypto');
const { loadConfig } = require('../src/config');
const { createChatServer } = require('../src/server/index');
const { EncryptedKeyStore } = require('../src/crypto/keystore');
const { ChatClient } = require('../src/client/ChatClient');

const FAST_KDF = { opslimit: 2, memlimit: 64 * 1024 * 1024 };
const ADMIN = { username: 'admin', password: 'admin-password-1234' };

async function startServer(overrides = {}) {
  const config = loadConfig({
    nodeEnv: 'test', dbFile: ':memory:', allowInsecureTransport: true,
    jwtSecret: crypto.randomBytes(32).toString('hex'), totpEncryptionKey: crypto.randomBytes(32).toString('hex'),
    bootstrapAdminUser: ADMIN.username, bootstrapAdminPassword: ADMIN.password, ...overrides,
  });
  const s = await createChatServer(config);
  const addr = await s.listen(0, '127.0.0.1');
  s.baseUrl = `http://127.0.0.1:${addr.port}`;
  s.config = config;
  return s;
}

async function http(base, method, path, body, token) {
  const res = await fetch(base + path, {
    method, headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const t = await res.text();
  return { status: res.status, body: t ? JSON.parse(t) : null };
}

const adminTokens = new Map(); // cached: per-username login rate limit is 10/min
async function adminToken(base) {
  if (!adminTokens.has(base)) adminTokens.set(base, (await http(base, 'POST', '/auth/login', ADMIN)).body.accessToken);
  return adminTokens.get(base);
}

async function makeUser(srv, username, password = `${username}-password-123`) {
  const tok = await adminToken(srv.baseUrl);
  const r = await http(srv.baseUrl, 'POST', '/admin/users', { username, password }, tok);
  if (r.status !== 201) throw new Error(JSON.stringify(r));
  return { ...r.body, password };
}

async function makeClient(srv, username, { connect = true } = {}) {
  const u = await makeUser(srv, username);
  const ks = await EncryptedKeyStore.open(null, u.password, { kdf: FAST_KDF });
  const c = new ChatClient({ baseUrl: srv.baseUrl, keystore: ks });
  await c.login(username, u.password);
  await c.setupKeys();
  if (connect) await c.connect();
  c.password = u.password;
  return c;
}

const once = (emitter, ev, ms = 5000) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error(`timeout waiting for ${ev}`)), ms);
  emitter.once(ev, (x) => { clearTimeout(t); resolve(x); });
});
const collect = (emitter, ev, n, ms = 5000) => new Promise((resolve, reject) => {
  const out = [];
  const t = setTimeout(() => reject(new Error(`timeout: got ${out.length}/${n} ${ev}`)), ms);
  const h = (x) => { out.push(x); if (out.length === n) { clearTimeout(t); emitter.off(ev, h); resolve(out); } };
  emitter.on(ev, h);
});

module.exports = { startServer, http, adminToken, makeUser, makeClient, once, collect, ADMIN, FAST_KDF };
