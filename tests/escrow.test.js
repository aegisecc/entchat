'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sodium = require('../src/crypto/sodium');
const { startServer, http, makeClient, makeUser, adminToken, once } = require('./helpers');

let srv; let escrowKp;
test.before(async () => {
  const s = await sodium.ready();
  escrowKp = s.crypto_box_keypair(); // in production generated and kept OFFLINE
  srv = await startServer({ escrowMode: 'journal', escrowPublicKey: sodium.b64.enc(escrowKp.publicKey) });
});
test.after(() => srv.close());

const open = (sealedB64) => sodium.get().crypto_box_seal_open(sodium.b64.dec(sealedB64), escrowKp.publicKey, escrowKp.privateKey);

test('journal escrow: dual-control release; only the offline key can open sealed records', async () => {
  const a = await makeClient(srv, 'esc-a');
  const b = await makeClient(srv, 'esc-b');
  const got = once(b, 'message');
  await a.send(b.userId, 'quarterly numbers');
  await got;
  // Server stores only sealed blobs; no plaintext.
  const raw = JSON.stringify(srv.svc.db.prepare('SELECT * FROM compliance_journal').all());
  assert.ok(!raw.includes('quarterly'));

  await makeUser(srv, 'admin2', 'admin2-password-1');
  // promote admin2 for the test
  srv.svc.db.prepare("UPDATE users SET role='admin' WHERE username='admin2'").run();
  const t1 = await adminToken(srv.baseUrl);
  const t2 = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'admin2', password: 'admin2-password-1' })).body.accessToken;

  assert.equal((await http(srv.baseUrl, 'POST', '/admin/escrow/requests', { targetUserId: a.userId, reason: 'x' }, t1)).status, 400, 'reason required');
  const req = (await http(srv.baseUrl, 'POST', '/admin/escrow/requests', { targetUserId: a.userId, reason: 'Subpoena #2026-117, litigation hold' }, t1)).body;
  assert.equal((await http(srv.baseUrl, 'POST', `/admin/escrow/requests/${req.id}/release`, {}, t1)).status, 400, 'not approved yet');
  assert.equal((await http(srv.baseUrl, 'POST', `/admin/escrow/requests/${req.id}/approve`, {}, t1)).status, 400, 'requester cannot self-approve');
  const ap = (await http(srv.baseUrl, 'POST', `/admin/escrow/requests/${req.id}/approve`, {}, t2)).body;
  assert.equal(ap.status, 'approved');
  const rel = (await http(srv.baseUrl, 'POST', `/admin/escrow/requests/${req.id}/release`, {}, t2)).body;

  const journal = rel.journal.map((j) => JSON.parse(new TextDecoder().decode(open(j.sealed))));
  assert.equal(journal[0].body, 'quarterly numbers');
  const ik = rel.keys.find((k) => k.kind === 'identity');
  assert.deepEqual(open(ik.sealed), a.identity().privateKey);
  for (const e of ['escrow.request', 'escrow.approve', 'escrow.release']) assert.equal(srv.svc.audit.query({ event: e }).length, 1);
  a.close(); b.close();
});

test('escrow policy: bundle upload without an identity deposit is refused', async () => {
  const u = await makeUser(srv, 'esc-c');
  const l = (await http(srv.baseUrl, 'POST', '/auth/login', { username: 'esc-c', password: u.password })).body;
  const keys = require('../src/crypto/keys');
  const id = keys.generateIdentityKeyPair();
  const body = keys.bundleForUpload(id, keys.generateSignedPreKey(id, 1), []);
  const r = await http(srv.baseUrl, 'PUT', '/keys/bundle', body, l.accessToken);
  assert.equal(r.status, 400);
  assert.match(r.body.error, /escrow/);
});
