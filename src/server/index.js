'use strict';
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const sodium = require('../crypto/sodium');
const { loadConfig } = require('../config');
const { createApp, createServices } = require('./app');
const { ChatWsServer } = require('./wsServer');

/**
 * Build the full server (REST + WSS + retention) without listening. Used by main and tests.
 */
async function createChatServer(config) {
  await sodium.ready();
  const svc = createServices(config);
  let ws = null;
  const hooks = {
    onLogout: (auth) => ws && ws.disconnectSession(auth.sid),
    onDeactivate: (userId) => ws && ws.disconnectUser(userId, 4403, 'account deactivated'),
    onPrekeysLow: (userId, remaining) => ws && ws.sendToUser(userId, { type: 'prekeys_low', remaining }),
    onIdentityChanged: (userId) => ws && ws.wss.clients.forEach((c) => c.auth && c.auth.userId !== userId && c.send(JSON.stringify({ type: 'identity_changed', userId }))),
  };
  const app = createApp(config, svc, hooks);

  let server;
  if (config.tlsCertFile && config.tlsKeyFile) {
    // TLS 1.2 minimum; Node's default cipher list is already AEAD/forward-secret only for 1.3.
    server = https.createServer({ cert: fs.readFileSync(config.tlsCertFile), key: fs.readFileSync(config.tlsKeyFile), minVersion: 'TLSv1.2' }, app);
  } else {
    server = http.createServer(app); // only behind a TLS-terminating proxy, or dev with explicit opt-in
  }
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  ws = new ChatWsServer({ server, config, svc });
  svc.retention.start();

  if (config.bootstrapAdminUser && svc.users.count() === 0) {
    await svc.auth.register({ username: config.bootstrapAdminUser, password: config.bootstrapAdminPassword, role: 'admin' });
    console.log(`bootstrap admin "${config.bootstrapAdminUser}" created - rotate its password and unset BOOTSTRAP_ADMIN_* now`);
  }

  return {
    server, svc, ws, app,
    listen: (port = config.port, host = config.host) => new Promise((r) => server.listen(port, host, () => r(server.address()))),
    close: async () => { svc.retention.stop(); await ws.close(); await new Promise((r) => server.close(() => r())); svc.db.close(); },
  };
}

if (require.main === module) {
  (async () => {
    const config = loadConfig();
    const s = await createChatServer(config);
    const addr = await s.listen();
    const scheme = config.tlsCertFile ? 'https/wss' : (config.tlsTerminatedUpstream ? 'http (TLS at proxy)' : 'http/ws INSECURE (dev only)');
    console.log(`EntChat listening on ${addr.address}:${addr.port} [${scheme}] escrow=${config.escrowMode} retention=${config.retentionDays}d`);
    const shutdown = async () => { await s.close(); process.exit(0); };
    process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
  })().catch((e) => { console.error(e.message); process.exit(1); });
}

module.exports = { createChatServer };
