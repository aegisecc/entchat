'use strict';
/**
 * REST API: authentication, user directory, key bundle distribution, admin/compliance.
 * The server only ever handles public keys, ciphertext and metadata.
 */
const express = require('express');
const { openDb } = require('../storage/db');
const { UserStore } = require('../storage/userStore');
const { KeyBundleStore } = require('../storage/keyBundleStore');
const { MessageStore } = require('../storage/messageStore');
const { TokenStore } = require('../storage/tokenStore');
const { AuditLog } = require('../compliance/auditLog');
const { RetentionService } = require('../compliance/retention');
const { EscrowService, EscrowError } = require('../compliance/escrow');
const { TokenService } = require('../auth/tokens');
const { TotpService } = require('../auth/totp');
const { AuthService, AuthError } = require('../auth/authService');
const { PasswordPolicyError, verifyPassword } = require('../auth/passwords');
const { verifySignedPreKey } = require('../crypto/keys');
const { b64 } = require('../crypto/sodium');
const v = require('./validate');
const { WindowLimiter, limitMiddleware } = require('./rateLimit');

const MAX_OPKS_STORED = 500;

function createServices(config) {
  const db = openDb(config.dbFile);
  const users = new UserStore(db);
  const keysStore = new KeyBundleStore(db);
  const messages = new MessageStore(db);
  const tokenStore = new TokenStore(db);
  const audit = new AuditLog(db, { sink: config.auditSink });
  const tokens = new TokenService({ config, tokenStore, users });
  const totp = new TotpService({ encryptionKeyHex: config.totpEncryptionKey, issuer: config.totpIssuer });
  const auth = new AuthService({ config, users, tokenStore, tokens, totp, audit });
  const escrow = new EscrowService({ db, config, audit });
  const retention = new RetentionService({ config, messages, tokens: tokenStore, audit });
  return { db, users, keysStore, messages, tokenStore, audit, tokens, totp, auth, escrow, retention };
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function createApp(config, svc, hooks = {}) {
  const app = express();
  app.disable('x-powered-by');
  if (config.tlsTerminatedUpstream) app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));
  // Express 5 leaves req.body undefined when no JSON was sent; handlers expect an object.
  app.use((req, res, next) => { if (req.body === undefined) req.body = {}; next(); });

  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    });
    if (!config.allowInsecureTransport) res.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    next();
  });

  const requireAuth = (req, res, next) => {
    const h = req.get('authorization') || '';
    const m = /^Bearer (.+)$/.exec(h);
    if (!m) return res.status(401).json({ error: 'unauthorized' });
    try { req.auth = svc.tokens.verifyAccess(m[1]); return next(); } catch { return res.status(401).json({ error: 'unauthorized' }); }
  };
  const requireAdmin = (req, res, next) => (req.auth.role === 'admin' ? next() : res.status(403).json({ error: 'forbidden' }));

  // Brute-force / credential-stuffing throttles (in addition to per-account lockout).
  const authIpLimiter = new WindowLimiter({ limit: 30, windowMs: 60_000 });
  const authUserLimiter = new WindowLimiter({ limit: 10, windowMs: 60_000 });
  const authLimits = [
    limitMiddleware(authIpLimiter, (req) => `ip:${req.ip}`),
    limitMiddleware(authUserLimiter, (req) => `u:${String((req.body && req.body.username) || '').toLowerCase()}`),
  ];
  const bundleLimiter = new WindowLimiter({ limit: config.bundleFetchPerHour, windowMs: 3600_000 });
  // Password/TOTP re-checks made with a valid session: a stolen token must not allow guessing them.
  const stepUpLimiter = new WindowLimiter({ limit: 10, windowMs: 15 * 60_000 });
  const stepUpLimit = limitMiddleware(stepUpLimiter, (req) => req.auth.userId);
  const pairLimiter = new WindowLimiter({ limit: 10, windowMs: 3600_000 });

  app.get('/healthz', (req, res) => res.json({ ok: true }));

  // ---------- auth ----------
  app.post('/auth/register', ...authLimits, wrap(async (req, res) => {
    if (!config.allowSelfRegistration) return res.status(403).json({ error: 'self registration disabled; ask an administrator' });
    const u = await svc.auth.register({ username: req.body.username, password: req.body.password });
    return res.status(201).json(u);
  }));
  app.post('/auth/login', ...authLimits, wrap(async (req, res) => {
    res.json(await svc.auth.login({ username: req.body.username, password: req.body.password }, { ip: req.ip }));
  }));
  app.post('/auth/login/totp', limitMiddleware(authIpLimiter, (req) => `ip:${req.ip}`), wrap(async (req, res) => {
    res.json(await svc.auth.loginTotp({ mfaToken: req.body.mfaToken, code: req.body.code }, { ip: req.ip }));
  }));
  app.post('/auth/refresh', limitMiddleware(authIpLimiter, (req) => `ip:${req.ip}`), wrap(async (req, res) => {
    res.json(svc.auth.refresh(req.body.refreshToken));
  }));
  app.post('/auth/logout', requireAuth, (req, res) => {
    svc.auth.logout(req.auth);
    if (hooks.onLogout) hooks.onLogout(req.auth);
    res.status(204).end();
  });
  app.post('/auth/2fa/setup', requireAuth, stepUpLimit, wrap(async (req, res) => res.json(await svc.auth.totpSetup(req.auth.userId))));
  app.post('/auth/2fa/enable', requireAuth, stepUpLimit, wrap(async (req, res) => { svc.auth.totpEnable(req.auth.userId, req.body.code); res.status(204).end(); }));
  app.post('/auth/2fa/disable', requireAuth, stepUpLimit, wrap(async (req, res) => { await svc.auth.totpDisable(req.auth.userId, req.body); res.status(204).end(); }));

  // ---------- directory / config ----------
  app.get('/users', requireAuth, (req, res) => res.json(svc.users.directory()));
  app.get('/config/escrow', requireAuth, (req, res) => res.json(svc.escrow.publicInfo()));

  // ---------- key bundles ----------
  const depositEscrow = (userId, list) => {
    if (!list) return;
    if (!Array.isArray(list) || list.length > 4) throw new v.ValidationError('escrow must be an array');
    for (const e of list) svc.escrow.deposit(userId, e);
  };

  app.put('/keys/bundle', requireAuth, wrap(async (req, res) => {
    const userId = req.auth.userId;
    const ik = v.bytes(req.body.identityKey, 32, 'identityKey');
    const spk = v.spk(req.body.signedPreKey);
    const opks = v.opks(req.body.oneTimePreKeys || [], 200);
    // Server-side check is defence in depth; clients MUST verify again (server is untrusted).
    if (!verifySignedPreKey(ik, spk)) throw new v.ValidationError('signedPreKey signature invalid');
    const existing = svc.keysStore.getIdentityKey(userId);
    if (existing && existing !== req.body.identityKey) {
      // Replacing an identity key is what a key-substitution attacker who stole a session
      // would do. Require the password again (step-up auth) and audit loudly.
      if (!stepUpLimiter.hit(userId)) return res.status(429).json({ error: 'rate_limited' });
      const user = svc.users.byId(userId);
      const ok = await verifyPassword(req.body.password, user.password_hash, config.bcryptCost);
      if (!ok) svc.audit.log('auth.stepup.failure', { actorId: userId, subjectId: userId, details: { action: 'identity_key_change', ip: req.ip } });
      if (!ok) throw new AuthError('password required to replace identity key', 403, 'forbidden');
    }
    // Validate everything before writing anything.
    const identityChanging = existing && existing !== req.body.identityKey;
    const opksAfter = (identityChanging ? 0 : svc.keysStore.countOneTimePreKeys(userId)) + opks.length;
    if (opksAfter > MAX_OPKS_STORED) throw new v.ValidationError('too many one-time prekeys');
    const escrowList = req.body.escrow;
    if (svc.escrow.enabled && !svc.escrow.hasIdentityDeposit(userId) && !(Array.isArray(escrowList) && escrowList.some((e) => e && e.kind === 'identity'))) {
      throw new v.ValidationError('escrow policy requires an identity key deposit');
    }
    depositEscrow(userId, escrowList);
    const r = svc.keysStore.setIdentityKey(userId, req.body.identityKey);
    svc.keysStore.addSignedPreKey(userId, { keyId: spk.keyId, publicKey: req.body.signedPreKey.publicKey, signature: req.body.signedPreKey.signature });
    svc.keysStore.addOneTimePreKeys(userId, opks);
    svc.audit.log(r.changed ? 'keys.identity.changed' : 'keys.bundle.uploaded', { actorId: userId, subjectId: userId, details: { spkId: spk.keyId, opkCount: opks.length } });
    if (r.changed && hooks.onIdentityChanged) hooks.onIdentityChanged(userId);
    res.status(204).end();
  }));

  app.post('/keys/signed-prekey', requireAuth, wrap(async (req, res) => {
    const userId = req.auth.userId;
    const spk = v.spk(req.body);
    const ikB64 = svc.keysStore.getIdentityKey(userId);
    if (!ikB64) throw new v.ValidationError('upload a bundle first');
    if (!verifySignedPreKey(b64.dec(ikB64), spk)) throw new v.ValidationError('signature invalid');
    depositEscrow(userId, req.body.escrow);
    svc.keysStore.addSignedPreKey(userId, { keyId: spk.keyId, publicKey: req.body.publicKey, signature: req.body.signature });
    svc.audit.log('keys.spk.rotated', { actorId: userId, subjectId: userId, details: { spkId: spk.keyId } });
    res.status(204).end();
  }));

  app.post('/keys/one-time-prekeys', requireAuth, wrap(async (req, res) => {
    const userId = req.auth.userId;
    const opks = v.opks(req.body.oneTimePreKeys, 200);
    if (svc.keysStore.countOneTimePreKeys(userId) + opks.length > MAX_OPKS_STORED) throw new v.ValidationError('too many one-time prekeys');
    svc.keysStore.addOneTimePreKeys(userId, opks);
    svc.audit.log('keys.opk.replenished', { actorId: userId, subjectId: userId, details: { count: opks.length } });
    res.json({ count: svc.keysStore.countOneTimePreKeys(userId) });
  }));

  app.get('/keys/status', requireAuth, (req, res) => {
    const spk = svc.keysStore.currentSignedPreKey(req.auth.userId);
    res.json({ oneTimePreKeys: svc.keysStore.countOneTimePreKeys(req.auth.userId), signedPreKey: spk ? { keyId: spk.key_id, createdAt: spk.created_at } : null });
  });

  app.get('/keys/bundle/:userId', requireAuth, (req, res) => {
    const requester = req.auth.userId;
    const target = req.params.userId;
    // OPK-exhaustion defence: limit bundle fetches per requester and per (requester,target).
    if (!bundleLimiter.hit(requester) || !pairLimiter.hit(`${requester}>${target}`)) return res.status(429).json({ error: 'rate_limited' });
    const user = svc.users.byId(target);
    if (!user) return res.status(404).json({ error: 'not_found' });
    if (!user.active) return res.status(410).json({ error: 'account deactivated' }); // no new sessions
    const bundle = svc.keysStore.fetchBundle(target);
    if (!bundle) return res.status(404).json({ error: 'no key bundle' });
    svc.audit.log('keys.bundle.fetched', { actorId: requester, subjectId: target, details: { opkId: bundle.oneTimePreKey ? bundle.oneTimePreKey.keyId : null } });
    const remaining = svc.keysStore.countOneTimePreKeys(target);
    if (remaining < 10 && hooks.onPrekeysLow) hooks.onPrekeysLow(target, remaining);
    return res.json({ userId: target, username: user.username, ...bundle });
  });

  // ---------- admin / compliance ----------
  const admin = express.Router();
  admin.use(requireAuth, requireAdmin);
  admin.post('/users', wrap(async (req, res) => {
    const role = req.body.role === 'admin' ? 'admin' : 'user';
    res.status(201).json(await svc.auth.register({ username: req.body.username, password: req.body.password, role }, req.auth.userId));
  }));
  admin.post('/users/:id/deactivate', (req, res) => {
    const u = svc.users.byId(req.params.id);
    if (!u) return res.status(404).json({ error: 'not_found' });
    svc.users.setActive(u.id, false);
    svc.tokenStore.revokeAllForUser(u.id);
    if (hooks.onDeactivate) hooks.onDeactivate(u.id);
    svc.audit.log('user.deactivated', { actorId: req.auth.userId, subjectId: u.id });
    return res.status(204).end();
  });
  admin.post('/users/:id/reactivate', (req, res) => {
    const u = svc.users.byId(req.params.id);
    if (!u) return res.status(404).json({ error: 'not_found' });
    svc.users.setActive(u.id, true);
    svc.users.resetFailures(u.id);
    svc.audit.log('user.reactivated', { actorId: req.auth.userId, subjectId: u.id });
    return res.status(204).end();
  });
  admin.get('/audit', (req, res) => {
    svc.audit.log('audit.read', { actorId: req.auth.userId, details: { filter: { ...req.query } } }); // who watches the watchers
    res.json(svc.audit.query(req.query));
  });
  admin.get('/audit/verify', (req, res) => res.json(svc.audit.verify()));
  admin.post('/retention/run', (req, res) => res.json(svc.retention.run()));
  admin.post('/escrow/requests', (req, res) => res.status(201).json(svc.escrow.request(req.auth.userId, req.body.targetUserId, req.body.reason)));
  admin.post('/escrow/requests/:id/approve', (req, res) => res.json(svc.escrow.approve(req.auth.userId, req.params.id)));
  admin.post('/escrow/requests/:id/release', (req, res) => res.json(svc.escrow.release(req.auth.userId, req.params.id)));
  app.use('/admin', admin);

  app.use((req, res) => res.status(404).json({ error: 'not_found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof AuthError || err instanceof v.ValidationError) return res.status(err.status).json({ error: err.message });
    if (err instanceof PasswordPolicyError || err instanceof EscrowError) return res.status(400).json({ error: err.message });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'payload too large' });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid json' });
    console.error(err);
    return res.status(500).json({ error: 'internal error' });
  });
  return app;
}

module.exports = { createApp, createServices };
