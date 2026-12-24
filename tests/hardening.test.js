'use strict';
// Regression tests from the December 2026 security review.
const test = require('node:test');
const assert = require('node:assert/strict');
const keys = require('../src/crypto/keys');
const { startServer, http, makeUser, makeClient } = require('./helpers');

let srv;
test.before(async () => { srv = await startServer(); });
test.after(() => srv.close());
const login = async (u) => (await http(srv.baseUrl, 'POST', '/auth/login', { username: u.username, password: u.password })).body.accessToken;

test('requests without a JSON body are a client error, not a 500', async () => {
  for (const path of ['/auth/login', '/auth/login/totp', '/auth/refresh']) {
    const r = await fetch(srv.baseUrl + path, { method: 'POST' });
    assert.equal(r.status, 401, path);
  }
});

test('a stolen session cannot guess the second factor without limit', async () => {
  const token = await login(await makeUser(srv, 'mallory2fa'));
  await http(srv.baseUrl, 'POST', '/auth/2fa/setup', {}, token);
  const codes = [];
  for (let i = 0; i < 12; i++) codes.push((await http(srv.baseUrl, 'POST', '/auth/2fa/enable', { code: '000000' }, token)).status);
  assert.equal(codes[0], 400);
  assert.equal(codes.at(-1), 429);
});

test('wrong password on identity-key replacement is throttled and audited', async () => {
  const c = await makeClient(srv, 'stepup', { connect: false });
  const identity = keys.generateIdentityKeyPair();
  const bundle = keys.bundleForUpload(identity, keys.generateSignedPreKey(identity, 1), []);
  const codes = [];
  for (let i = 0; i < 12; i++) codes.push((await http(srv.baseUrl, 'PUT', '/keys/bundle', { ...bundle, password: `guess-${i}` }, c.auth.accessToken)).status);
  assert.equal(codes[0], 403);
  assert.equal(codes.at(-1), 429);
  assert.ok(srv.svc.audit.query({ event: 'auth.stepup.failure' }).length > 0);
});
