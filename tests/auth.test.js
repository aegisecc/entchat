'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { generateSync } = require('otplib');
const { startServer, http, makeUser } = require('./helpers');

let srv; let open;
test.before(async () => {
  srv = await startServer();
  open = await startServer({ allowSelfRegistration: true });
});
test.after(async () => { await srv.close(); await open.close(); });

test('self-registration is disabled by default (admin provisioning)', async () => {
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/register', { username: 'x1', password: 'long-enough-pass' })).status, 403);
});

test('registration enforces policy and stores bcrypt(cost>=12) hash only', async () => {
  const b = open.baseUrl;
  assert.equal((await http(b, 'POST', '/auth/register', { username: 'weak', password: 'short' })).status, 400);
  assert.equal((await http(b, 'POST', '/auth/register', { username: 'long', password: 'é'.repeat(40) })).status, 400, '>72 bytes rejected (bcrypt truncation)');
  assert.equal((await http(b, 'POST', '/auth/register', { username: 'bad name!', password: 'long-enough-pass' })).status, 400);
  const r = await http(b, 'POST', '/auth/register', { username: 'carol', password: 'carol-password-1' });
  assert.equal(r.status, 201);
  assert.equal((await http(b, 'POST', '/auth/register', { username: 'CAROL', password: 'carol-password-1' })).status, 409);
  const row = open.svc.users.byUsername('carol');
  assert.match(row.password_hash, /^\$2b\$12\$/);
  assert.ok(!JSON.stringify(row).includes('carol-password-1'));
});

test('login issues 15-minute JWT and opaque refresh token', async () => {
  await makeUser(srv, 'dave', 'dave-password-123');
  const r = await http(srv.baseUrl, 'POST', '/auth/login', { username: 'dave', password: 'dave-password-123' });
  assert.equal(r.status, 200);
  const p = jwt.decode(r.body.accessToken);
  assert.equal(p.exp - p.iat, 900);
  assert.ok(p.jti && p.sid);
  assert.equal(r.body.refreshToken.length, 43);
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login', { username: 'dave', password: 'wrong-password-1' })).body.error, 'invalid credentials');
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login', { username: 'nobody', password: 'wrong-password-1' })).body.error, 'invalid credentials');
});

test('account locks after repeated failures (uniform error)', async () => {
  await makeUser(srv, 'erin', 'erin-password-123');
  for (let i = 0; i < 5; i++) await http(srv.baseUrl, 'POST', '/auth/login', { username: 'erin', password: 'bad-password-xx' });
  const r = await http(srv.baseUrl, 'POST', '/auth/login', { username: 'erin', password: 'erin-password-123' });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'invalid credentials');
  assert.ok(srv.svc.users.byUsername('erin').locked_until > Date.now());
});

test('refresh token rotation; reuse revokes the whole session', async () => {
  await makeUser(srv, 'frank', 'frank-password-12');
  const l = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'frank', password: 'frank-password-12' })).body;
  const r1 = await http(srv.baseUrl, 'POST', '/auth/refresh', { refreshToken: l.refreshToken });
  assert.equal(r1.status, 200);
  assert.notEqual(r1.body.refreshToken, l.refreshToken);
  // attacker replays the old (already rotated) token
  const reuse = await http(srv.baseUrl, 'POST', '/auth/refresh', { refreshToken: l.refreshToken });
  assert.equal(reuse.status, 401);
  assert.match(reuse.body.error, /reuse/);
  // legitimate holder's new tokens are dead too (session revoked)
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/refresh', { refreshToken: r1.body.refreshToken })).status, 401);
  assert.equal((await http(srv.baseUrl, 'GET', '/users', undefined, r1.body.accessToken)).status, 401);
  assert.equal(srv.svc.audit.query({ event: 'auth.refresh.reuse_detected' }).length, 1);
});

test('forged JWTs are rejected (alg=none, wrong secret, wrong audience, expired)', async () => {
  const user = await makeUser(srv, 'gina', 'gina-password-123');
  const l = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'gina', password: user.password })).body;
  const p = jwt.decode(l.accessToken);
  const none = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${Buffer.from(JSON.stringify({ ...p, role: 'admin' })).toString('base64url')}.`;
  const wrongKey = jwt.sign({ ...p }, 'x'.repeat(32), { algorithm: 'HS256' });
  const { exp, ...rest } = p;
  const wrongAud = jwt.sign({ ...rest, aud: 'other' }, srv.config.jwtSecret, { algorithm: 'HS256', expiresIn: 60 });
  const expired = jwt.sign({ ...rest, iat: 1, exp: 2 }, srv.config.jwtSecret, { algorithm: 'HS256' });
  for (const t of [none, wrongKey, wrongAud, expired]) assert.equal((await http(srv.baseUrl, 'GET', '/users', undefined, t)).status, 401);
  assert.equal((await http(srv.baseUrl, 'GET', '/users', undefined, l.accessToken)).status, 200);
  assert.equal((await http(srv.baseUrl, 'GET', '/admin/audit', undefined, l.accessToken)).status, 403, 'non-admin blocked');
});

test('TOTP 2FA: enrolment, MFA login, code replay rejected, single-use mfa token', async () => {
  const u = await makeUser(srv, 'hank', 'hank-password-123');
  const l = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'hank', password: u.password })).body;
  const setup = (await http(srv.baseUrl, 'POST', '/auth/2fa/setup', {}, l.accessToken)).body;
  assert.match(setup.qrDataUrl, /^data:image\/png;base64,/);
  assert.match(setup.otpauthUri, /^otpauth:\/\/totp\//);
  assert.ok(!JSON.stringify(srv.svc.users.byUsername('hank')).includes(setup.secret), 'secret encrypted at rest');
  // Use the previous time step for enrolment so the login can use the current one.
  const prevCode = generateSync({ secret: setup.secret, epoch: Math.floor(Date.now() / 1000) - 30 });
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/2fa/enable', { code: prevCode }, l.accessToken)).status, 204);

  const step1 = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'hank', password: u.password })).body;
  assert.equal(step1.mfaRequired, true);
  assert.equal(step1.accessToken, undefined);
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login/totp', { mfaToken: step1.mfaToken, code: '000000' })).status, 401);
  const step1b = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'hank', password: u.password })).body;
  const code = generateSync({ secret: setup.secret });
  const ok = await http(srv.baseUrl, 'POST', '/auth/login/totp', { mfaToken: step1b.mfaToken, code });
  assert.equal(ok.status, 200);
  assert.ok(ok.body.accessToken);
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login/totp', { mfaToken: step1b.mfaToken, code })).status, 401, 'mfa token single use');
  const step1c = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'hank', password: u.password })).body;
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login/totp', { mfaToken: step1c.mfaToken, code })).status, 401, 'same TOTP code cannot be replayed');
});

test('JWT secret rotation: tokens signed with the previous secret verify during the window', async () => {
  const crypto = require('node:crypto');
  const { TokenService } = require('../src/auth/tokens');
  const oldSecret = srv.config.jwtSecret;
  await makeUser(srv, 'ivan', 'ivan-password-123');
  const l = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'ivan', password: 'ivan-password-123' })).body;
  const rotated = new TokenService({ config: { ...srv.config, jwtSecret: crypto.randomBytes(32).toString('hex'), jwtSecretPrevious: oldSecret }, tokenStore: srv.svc.tokenStore, users: srv.svc.users });
  assert.equal(rotated.verifyAccess(l.accessToken).userId, srv.svc.users.byUsername('ivan').id);
  const after = new TokenService({ config: { ...srv.config, jwtSecret: crypto.randomBytes(32).toString('hex') }, tokenStore: srv.svc.tokenStore, users: srv.svc.users });
  assert.throws(() => after.verifyAccess(l.accessToken));
});
