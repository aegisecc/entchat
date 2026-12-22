'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const tls = require('node:tls');
const { execFileSync } = require('node:child_process');
const WebSocket = require('ws');
const { startServer, ADMIN } = require('./helpers');

let hasOpenssl = true;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch { hasOpenssl = false; }

test('WSS over TLS: authenticated socket works; TLS < 1.2 refused', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-'));
  const key = path.join(dir, 'key.pem'); const cert = path.join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', cert,
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' });
  const ca = fs.readFileSync(cert);
  const srv = await startServer({ allowInsecureTransport: false, tlsCertFile: cert, tlsKeyFile: key });
  try {
    const port = srv.server.address().port;
    const login = await new Promise((resolve, reject) => {
      const req = https.request({ host: '127.0.0.1', port, path: '/auth/login', method: 'POST', ca, headers: { 'content-type': 'application/json' } }, (res) => {
        let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve({ hsts: res.headers['strict-transport-security'], body: JSON.parse(d) }));
      });
      req.on('error', reject); req.end(JSON.stringify(ADMIN));
    });
    assert.match(login.hsts, /max-age=/);
    const ws = new WebSocket(`wss://127.0.0.1:${port}/ws`, { ca });
    await new Promise((r, j) => { ws.once('open', r); ws.once('error', j); });
    ws.send(JSON.stringify({ type: 'auth', token: login.body.accessToken }));
    const ready = await new Promise((r) => ws.once('message', (d) => r(JSON.parse(d))));
    assert.equal(ready.type, 'ready');
    assert.equal(ws._socket.getProtocol(), 'TLSv1.3');
    ws.close();
    await assert.rejects(new Promise((resolve, reject) => {
      const s = tls.connect({ host: '127.0.0.1', port, ca, maxVersion: 'TLSv1.1', minVersion: 'TLSv1' }, resolve);
      s.on('error', reject);
    }));
  } finally { await srv.close(); }
});

test('config refuses to start without TLS unless explicitly allowed', () => {
  const { loadConfig } = require('../src/config');
  const base = { jwtSecret: 'x'.repeat(32), totpEncryptionKey: 'ab'.repeat(32) };
  assert.throws(() => loadConfig({ ...base, allowInsecureTransport: false, tlsCertFile: undefined, tlsKeyFile: undefined, tlsTerminatedUpstream: false }), /TLS required/);
  assert.throws(() => loadConfig({ ...base, nodeEnv: 'production', allowInsecureTransport: true }), /forbidden in production/);
  assert.throws(() => loadConfig({ ...base, allowInsecureTransport: true, bcryptCost: 10 }), /BCRYPT_COST/);
  assert.throws(() => loadConfig({ ...base, allowInsecureTransport: true, jwtSecret: 'short' }), /JWT_SECRET/);
  assert.throws(() => loadConfig({ ...base, allowInsecureTransport: true, escrowMode: 'identity' }), /ESCROW_PUBLIC_KEY/);
});
