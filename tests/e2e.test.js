'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const WebSocket = require('ws');
const sodium = require('../src/crypto/sodium');
const { EncryptedKeyStore } = require('../src/crypto/keystore');
const { ChatClient } = require('../src/client/ChatClient');
const { startServer, http, adminToken, makeClient, once, collect, FAST_KDF } = require('./helpers');

let srv;
test.before(async () => { await sodium.ready(); srv = await startServer(); });
test.after(() => srv.close());

const dbDump = () => JSON.stringify([
  srv.svc.db.prepare('SELECT * FROM messages').all(),
  srv.svc.db.prepare('SELECT * FROM audit_log').all(),
]);

test('offline delivery, decryption, receipts, server-side deletion and no plaintext on server', async () => {
  const alice = await makeClient(srv, 'alice');
  const bob = await makeClient(srv, 'bob', { connect: false });

  const receipts = collect(alice, 'receipt', 2);
  await alice.send(bob.userId, 'TOP-SECRET merger details');
  await alice.send(bob.userId, 'second message');

  // While queued: ciphertext stored, plaintext nowhere in DB (messages or audit log).
  assert.equal(srv.svc.messages.pendingFor(bob.userId).length, 2);
  assert.ok(!dbDump().includes('TOP-SECRET'));

  const got = collect(bob, 'message', 2);
  await bob.connect();
  const msgs = await got;
  assert.deepEqual(msgs.map((m) => m.body), ['TOP-SECRET merger details', 'second message']);
  assert.ok(msgs.every((m) => m.from === alice.userId));

  const rs = await receipts;
  assert.ok(rs.every((r) => r.status === 'delivered' && r.to === bob.userId));
  assert.equal(srv.svc.messages.pendingFor(bob.userId).length, 0, 'ciphertext deleted after ack');

  // Reply goes over the established ratchet (no X3DH header any more after the reply)
  const back = once(alice, 'message');
  await bob.send(alice.userId, 'ack, received');
  assert.equal((await back).body, 'ack, received');
  const next = once(bob, 'message');
  await alice.send(bob.userId, 'third');
  assert.equal((await next).body, 'third');
  alice.close(); bob.close();
});

test('ciphertext length is padded to 256-byte buckets', async () => {
  const a = await makeClient(srv, 'pad-a');
  const b = await makeClient(srv, 'pad-b', { connect: false });
  await a.send(b.userId, 'x');
  await a.send(b.userId, 'a much longer message '.repeat(5));
  const lens = srv.svc.messages.pendingFor(b.userId).map((m) => sodium.b64.dec(m.envelope.ciphertext).length);
  assert.equal(lens[0], lens[1]);
  assert.equal((lens[0] - 16) % 256, 0); // 16 = Poly1305 tag
  a.close();
});

test('safety numbers match on both sides', async () => {
  const a = await makeClient(srv, 'sn-a');
  const b = await makeClient(srv, 'sn-b');
  const m = once(b, 'message');
  await a.send(b.userId, 'hi');
  await m;
  assert.equal(a.safetyNumber(b.userId), b.safetyNumber(a.userId));
  a.close(); b.close();
});

test('simultaneous session initiation converges', async () => {
  const a = await makeClient(srv, 'sim-a');
  const b = await makeClient(srv, 'sim-b');
  const ga = collect(a, 'message', 2); const gb = collect(b, 'message', 2);
  await Promise.all([a.send(b.userId, 'a1'), b.send(a.userId, 'b1')]);
  await Promise.all([a.send(b.userId, 'a2'), b.send(a.userId, 'b2')]);
  assert.deepEqual((await gb).map((m) => m.body), ['a1', 'a2']);
  assert.deepEqual((await ga).map((m) => m.body), ['b1', 'b2']);
  a.close(); b.close();
});

test('transport replay: re-sending a captured frame is rejected', async () => {
  const a = await makeClient(srv, 'rp-a');
  const b = await makeClient(srv, 'rp-b', { connect: false });
  let captured;
  const origSend = a.ws.send.bind(a.ws);
  a.ws.send = (data) => { const f = JSON.parse(data); if (f.type === 'send') captured = data; origSend(data); };
  await a.send(b.userId, 'pay invoice 42');
  const err = once(a, 'server_error');
  origSend(captured); // attacker/MITM replays the frame
  assert.equal((await err).code, 'replay');
  assert.equal(srv.svc.messages.pendingFor(b.userId).length, 1);
  a.close();
});

test('cryptographic replay: a re-injected envelope fails to decrypt and is not shown twice', async () => {
  const a = await makeClient(srv, 'cr-a');
  const b = await makeClient(srv, 'cr-b');
  let envelope;
  const raw = a.ws.send.bind(a.ws);
  a.ws.send = (d) => { const f = JSON.parse(d); if (f.type === 'send') envelope = f.envelope; raw(d); };
  const first = once(b, 'message');
  await a.send(b.userId, 'once');
  await first;
  // A malicious server re-injects the same ciphertext under a NEW server id, bypassing
  // transport dedupe. The ratchet has deleted that message key, so decryption fails.
  let shown = 0; b.on('message', () => { shown += 1; });
  const errP = once(b, 'decrypt_error');
  b._onMessage({ id: 'server-forged-0001', from: a.userId, envelope });
  assert.equal((await errP).from, a.userId);
  assert.equal(shown, 0);
  a.close(); b.close();
});

test('server key substitution (MITM on bundle) is detected by TOFU pinning', async () => {
  const a = await makeClient(srv, 'mitm-a');
  const b = await makeClient(srv, 'mitm-b');
  const m = once(b, 'message');
  await a.send(b.userId, 'hello'); await m;
  // Malicious server swaps Bob's identity: simulate by a fresh client for a new peer session.
  delete a.ks.get('sessions')[b.userId];
  const evil = await EncryptedKeyStore.open(null, 'x-password-123', { kdf: FAST_KDF });
  const mallory = new ChatClient({ baseUrl: srv.baseUrl, keystore: evil });
  await mallory.login('mitm-b', b.password); // attacker with Bob's credentials re-keys
  await mallory.setupKeys({ password: b.password });
  const changed = once(a, 'identity_changed');
  await assert.rejects(a.send(b.userId, 'secret'), /identity key .* changed/);
  assert.equal((await changed).peerId, b.userId);
  // Audit trail recorded the identity change
  assert.ok(srv.svc.audit.query({ event: 'keys.identity.changed', subjectId: b.userId }).length === 1);
  a.close(); b.close();
});

test('identity key replacement requires password step-up', async () => {
  const b = await makeClient(srv, 'stepup', { connect: false });
  const evil = await EncryptedKeyStore.open(null, 'x-password-123', { kdf: FAST_KDF });
  const thief = new ChatClient({ baseUrl: srv.baseUrl, keystore: evil });
  thief.auth = b.auth; thief.userId = b.userId; // stolen access token only
  await assert.rejects(thief.setupKeys(), /403/);
});

test('OPKs are consumed one per bundle fetch and replenished by the client', async () => {
  const a = await makeClient(srv, 'opk-a');
  const b = await makeClient(srv, 'opk-b');
  assert.equal(srv.svc.keysStore.countOneTimePreKeys(b.userId), 100);
  for (let i = 0; i < 91; i++) srv.svc.keysStore.claimOneTimePreKey(b.userId);
  const low = once(b, 'prekeys_low');
  const got = once(b, 'message');
  await a.send(b.userId, 'trigger'); // fetch -> 8 left -> server notifies Bob
  await low; await got;
  for (let i = 0; i < 50 && srv.svc.keysStore.countOneTimePreKeys(b.userId) < 100; i++) await new Promise((r) => setTimeout(r, 20));
  assert.equal(srv.svc.keysStore.countOneTimePreKeys(b.userId), 100);
  a.close(); b.close();
});

test('X3DH works without OPKs when exhausted', async () => {
  const a = await makeClient(srv, 'noopk-a');
  const b = await makeClient(srv, 'noopk-b');
  while (srv.svc.keysStore.claimOneTimePreKey(b.userId));
  b.removeAllListeners('prekeys_low');
  const got = once(b, 'message');
  await a.send(b.userId, 'no opk');
  assert.equal((await got).body, 'no opk');
  a.close(); b.close();
});

test('deactivated account: socket closed, cannot log in, cannot receive new sessions', async () => {
  const a = await makeClient(srv, 'deact-a');
  const b = await makeClient(srv, 'deact-b');
  const tok = await adminToken(srv.baseUrl);
  const closed = once(b, 'close');
  assert.equal((await http(srv.baseUrl, 'POST', `/admin/users/${b.userId}/deactivate`, {}, tok)).status, 204);
  assert.equal((await closed).code, 4403);
  assert.equal((await http(srv.baseUrl, 'GET', `/keys/bundle/${b.userId}`, undefined, a.auth.accessToken)).status, 410);
  assert.equal((await http(srv.baseUrl, 'POST', '/auth/login', { username: 'deact-b', password: b.password })).status, 401);
  assert.equal((await http(srv.baseUrl, 'GET', '/users', undefined, b.auth.accessToken)).status, 401, 'old token revoked');
  a.close();
});

test('logout closes the socket and revokes the token immediately', async () => {
  const a = await makeClient(srv, 'logout-a');
  const token = a.auth.accessToken;
  const closed = once(a, 'close');
  await a.api('POST', '/auth/logout');
  assert.equal((await closed).code, 4401);
  assert.equal((await http(srv.baseUrl, 'GET', '/users', undefined, token)).status, 401);
});

test('websocket rejects unauthenticated and stale frames', async () => {
  const ws = new WebSocket(`${srv.baseUrl.replace('http', 'ws')}/ws`);
  await once(ws, 'open');
  ws.send(JSON.stringify({ type: 'send', id: 'xxxxxxxx', to: 'y', envelope: {} }));
  const [code] = await new Promise((r) => ws.once('close', (...a) => r(a)));
  assert.equal(code, 4401);

  const a = await makeClient(srv, 'stale-a');
  const err = once(a, 'server_error');
  a.ws.send(JSON.stringify({ type: 'send', id: 'stale-0001', to: a.userId, ts: Date.now() - 3600_000, envelope: {} }));
  assert.equal((await err).code, 'stale');
  a.close();
});

test('audit log: hash chain verifies, holds no content, detects tampering', async () => {
  const v = srv.svc.audit.verify();
  assert.ok(v.ok && v.count > 10);
  const events = new Set(srv.svc.audit.query({ limit: 1000 }).map((e) => e.event));
  for (const e of ['message.stored', 'message.delivered', 'keys.bundle.fetched', 'auth.login.success', 'user.deactivated']) assert.ok(events.has(e), e);
  assert.ok(!dbDump().includes('merger'));
  assert.throws(() => srv.svc.audit.log('x', { details: { plaintext: 'no' } }), /not allowed/);
  srv.svc.db.prepare("UPDATE audit_log SET actor_id = 'forged' WHERE seq = 3").run();
  assert.equal(srv.svc.audit.verify().ok, false);
});

test('retention sweep deletes ciphertext older than policy', async () => {
  const s = srv.svc;
  s.db.prepare("INSERT INTO messages (id, client_msg_id, sender_id, recipient_id, envelope, created_at) VALUES ('old-1','c-old-1','u','v','{}',?)").run(Date.now() - 31 * 86400_000);
  const r = s.retention.run();
  assert.ok(r.messages >= 1);
  assert.equal(s.db.prepare("SELECT COUNT(*) n FROM messages WHERE id='old-1'").get().n, 0);
});
