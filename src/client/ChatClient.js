'use strict';
/**
 * Reference client (Node). All private keys and ratchet state live only in the
 * EncryptedKeyStore on this device; the server sees public keys and ciphertext.
 *
 * Session management notes:
 *  - Initial messages carry the X3DH header until the peer replies (so the responder can
 *    build the session from whichever message arrives first).
 *  - A peer may hold several sessions (e.g. both sides initiated simultaneously). Decrypt
 *    tries the matching/most-recent first; the session that last decrypted successfully
 *    becomes the sending session. Ratchet decrypt is transactional, so trial decryption
 *    never corrupts state.
 *  - Identity keys are pinned on first use (TOFU). A changed key blocks messaging with
 *    that peer until the user re-verifies the safety number (`trustIdentity`).
 *  - The decrypted payload carries {from,to} which is checked against the routing
 *    metadata, so the server cannot re-attribute a message to a different sender.
 */
const { EventEmitter } = require('node:events');
const crypto = require('node:crypto');
const WebSocket = require('ws');
const sodium = require('../crypto/sodium');
const keys = require('../crypto/keys');
const x3dh = require('../crypto/x3dh');
const { DoubleRatchet } = require('../crypto/doubleRatchet');

const { b64 } = sodium;
const MAX_SESSIONS_PER_PEER = 5;
const SEEN_IDS = 2000;
const SEND_TIMEOUT_MS = 10_000;
const PAD_BLOCK = 256;

/**
 * ISO/IEC 7816-4 padding to a 256-byte bucket before encryption, so ciphertext length
 * reveals only a coarse size class rather than the exact message length (traffic analysis).
 */
function pad(bytes) {
  const len = Math.ceil((bytes.length + 1) / PAD_BLOCK) * PAD_BLOCK;
  const out = new Uint8Array(len);
  out.set(bytes); out[bytes.length] = 0x80;
  return out;
}
function unpad(bytes) {
  let i = bytes.length - 1;
  while (i >= 0 && bytes[i] === 0) i--;
  if (i < 0 || bytes[i] !== 0x80) throw new Error('bad padding');
  return bytes.subarray(0, i);
}

class IdentityChangedError extends Error {
  constructor(peerId) { super(`identity key for ${peerId} changed - verify safety number before continuing`); this.peerId = peerId; }
}

class ChatClient extends EventEmitter {
  constructor({ baseUrl, keystore, wsOptions = {} }) {
    super();
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.ks = keystore;
    this.wsOptions = wsOptions;
    this.auth = null;
    this.ws = null;
    this._queue = Promise.resolve();
    this._pendingSends = new Map();
  }

  // ---------------- HTTP ----------------
  async api(method, path, body, { auth = true, retry = true } = {}) {
    const headers = { 'content-type': 'application/json' };
    if (auth) headers.authorization = `Bearer ${this.auth && this.auth.accessToken}`;
    const res = await fetch(this.baseUrl + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (res.status === 401 && auth && retry && this.auth && this.auth.refreshToken) {
      await this.refresh();
      return this.api(method, path, body, { auth, retry: false });
    }
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
    if (!res.ok) { const e = new Error(`${method} ${path} -> ${res.status} ${data && data.error}`); e.status = res.status; e.body = data; throw e; }
    return data;
  }

  _serialized(fn) { const p = this._queue.then(fn); this._queue = p.catch(() => {}); return p; }

  // ---------------- auth ----------------
  async login(username, password, totpCode) {
    let r = await this.api('POST', '/auth/login', { username, password }, { auth: false });
    if (r.mfaRequired) {
      if (!totpCode) { const e = new Error('mfa required'); e.mfaToken = r.mfaToken; throw e; }
      r = await this.api('POST', '/auth/login/totp', { mfaToken: r.mfaToken, code: totpCode }, { auth: false });
    }
    this.auth = r;
    this.userId = r.user.id;
    this._scheduleRefresh();
    return r.user;
  }

  async refresh() {
    const r = await this.api('POST', '/auth/refresh', { refreshToken: this.auth.refreshToken }, { auth: false });
    Object.assign(this.auth, r);
    this._scheduleRefresh();
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ type: 'reauth', token: r.accessToken }));
    return r;
  }

  _scheduleRefresh() {
    clearTimeout(this._refreshTimer);
    this._refreshTimer = setTimeout(() => this.refresh().catch((e) => this.emit('error', e)), this.auth.expiresIn * 800);
    this._refreshTimer.unref();
  }

  async logout() {
    clearTimeout(this._refreshTimer);
    try { await this.api('POST', '/auth/logout', undefined, { retry: false }); } finally { this.auth = null; this.close(); }
  }

  // ---------------- key management ----------------
  identity() {
    const id = this.ks.get('identity');
    return id ? { publicKey: b64.dec(id.publicKey), privateKey: b64.dec(id.privateKey) } : null;
  }

  async _escrowInfo() {
    if (!this._escrow) this._escrow = await this.api('GET', '/config/escrow');
    return this._escrow;
  }

  _seal(bytes, escrowPkB64) { return b64.enc(sodium.get().crypto_box_seal(bytes, b64.dec(escrowPkB64))); }

  /** Generate (first run) and publish IK + SPK + 100 OPKs. Idempotent. */
  async setupKeys({ password } = {}) {
    let identity = this.identity();
    if (!identity) {
      identity = keys.generateIdentityKeyPair();
      this.ks.set('identity', { publicKey: b64.enc(identity.publicKey), privateKey: b64.enc(identity.privateKey) });
      this.ks.set('spks', {}); this.ks.set('opks', {}); this.ks.set('sessions', {}); this.ks.set('trusted', {}); this.ks.set('seen', []);
      this.ks.set('nextSpkId', 1); this.ks.set('nextOpkId', 1);
    }
    const spk = this._newSignedPreKey(identity);
    const opks = this._newOneTimePreKeys(keys.OPK_BATCH);
    this.ks.save(); // persist privates BEFORE publishing publics, so a crash can't orphan them
    const body = keys.bundleForUpload(identity, spk, opks);
    const esc = await this._escrowInfo();
    if (esc.mode !== 'none') {
      body.escrow = [
        { kind: 'identity', keyId: 0, sealed: this._seal(identity.privateKey, esc.publicKey) },
        { kind: 'signed_prekey', keyId: spk.keyId, sealed: this._seal(spk.privateKey, esc.publicKey) },
      ];
    }
    if (password) body.password = password;
    await this.api('PUT', '/keys/bundle', body);
  }

  _newSignedPreKey(identity) {
    const id = this.ks.get('nextSpkId');
    const spk = keys.generateSignedPreKey(identity, id);
    const spks = this.ks.get('spks');
    spks[id] = { publicKey: b64.enc(spk.publicKey), privateKey: b64.enc(spk.privateKey), signature: b64.enc(spk.signature), createdAt: spk.createdAt };
    this.ks.set('nextSpkId', id + 1);
    return spk;
  }

  _newOneTimePreKeys(n) {
    const start = this.ks.get('nextOpkId');
    const list = keys.generateOneTimePreKeys(start, n);
    const opks = this.ks.get('opks');
    for (const k of list) opks[k.keyId] = { publicKey: b64.enc(k.publicKey), privateKey: b64.enc(k.privateKey) };
    this.ks.set('nextOpkId', start + n);
    return list;
  }

  /** Rotate SPK every 7 days, top up OPKs below the low watermark, expire old SPKs. */
  async maintainKeys(now = Date.now()) {
    const status = await this.api('GET', '/keys/status');
    const identity = this.identity();
    if (!status.signedPreKey || now - status.signedPreKey.createdAt >= keys.SPK_ROTATION_MS) {
      const spk = this._newSignedPreKey(identity);
      this.ks.save();
      const body = { keyId: spk.keyId, publicKey: b64.enc(spk.publicKey), signature: b64.enc(spk.signature) };
      const esc = await this._escrowInfo();
      if (esc.mode !== 'none') body.escrow = [{ kind: 'signed_prekey', keyId: spk.keyId, sealed: this._seal(spk.privateKey, esc.publicKey) }];
      await this.api('POST', '/keys/signed-prekey', body);
    }
    // Delete SPK private keys superseded for longer than the retention period (FS for SPKs).
    const spks = this.ks.get('spks');
    const ids = Object.keys(spks).map(Number).sort((a, b) => b - a);
    for (const id of ids.slice(1)) if (now - spks[id].createdAt > keys.SPK_RETENTION_MS + keys.SPK_ROTATION_MS) delete spks[id];
    if (status.oneTimePreKeys < keys.OPK_LOW_WATERMARK) {
      const list = this._newOneTimePreKeys(keys.OPK_BATCH - status.oneTimePreKeys);
      this.ks.save();
      await this.api('POST', '/keys/one-time-prekeys', { oneTimePreKeys: list.map((k) => ({ keyId: k.keyId, publicKey: b64.enc(k.publicKey) })) });
    }
    this.ks.save();
  }

  // ---------------- identity verification ----------------
  safetyNumber(peerId) {
    const ik = this.ks.get('trusted')[peerId];
    if (!ik) throw new Error('no identity known for peer');
    return keys.safetyNumber(this.userId, this.identity().publicKey, peerId, b64.dec(ik.key));
  }
  markVerified(peerId) { this.ks.get('trusted')[peerId].verified = true; this.ks.save(); }
  /** Accept a changed identity key (after out-of-band verification). Drops old sessions. */
  trustIdentity(peerId, identityKeyB64) {
    this.ks.get('trusted')[peerId] = { key: identityKeyB64, verified: false, firstSeen: Date.now() };
    delete this.ks.get('sessions')[peerId];
    this.ks.save();
  }

  /** Throws if ikB64 conflicts with the pinned key. Returns a function that pins it (call after success). */
  _checkTrust(peerId, ikB64) {
    const trusted = this.ks.get('trusted');
    const t = trusted[peerId];
    if (t && t.key !== ikB64) { this.emit('identity_changed', { peerId, newKey: ikB64 }); throw new IdentityChangedError(peerId); }
    return () => { if (!trusted[peerId]) trusted[peerId] = { key: ikB64, verified: false, firstSeen: Date.now() }; };
  }

  // ---------------- sessions ----------------
  _sessions(peerId) { const all = this.ks.get('sessions'); return (all[peerId] ||= []); }
  _promote(peerId, s) {
    const list = this._sessions(peerId).filter((x) => x !== s);
    list.unshift(s);
    this.ks.get('sessions')[peerId] = list.slice(0, MAX_SESSIONS_PER_PEER);
  }

  async _ensureSession(peerId) {
    const list = this._sessions(peerId);
    if (list.length) return list[0];
    const bundle = await this.api('GET', `/keys/bundle/${encodeURIComponent(peerId)}`);
    const pin = this._checkTrust(peerId, bundle.identityKey);
    const r = x3dh.initiate(this.identity(), bundle); // verifies SPK signature
    pin();
    const ratchet = DoubleRatchet.initInitiator(r.sharedKey, r.responderRatchetKey, r.associatedData);
    const s = { ratchet: ratchet.toJSON(), ephemeral: r.header.ephemeralKey, pendingX3dh: r.header, createdAt: Date.now() };
    this._promote(peerId, s);
    return s;
  }

  /** Encrypt and send. Resolves with the client message id once the server has stored it. */
  send(peerId, text) {
    return this._serialized(async () => {
      const s = await this._ensureSession(peerId);
      const ratchet = DoubleRatchet.fromJSON(s.ratchet);
      const id = crypto.randomUUID();
      const sentAt = Date.now();
      const payload = { from: this.userId, to: peerId, body: text, sentAt };
      const { header, ciphertext } = ratchet.encrypt(pad(sodium.utf8(JSON.stringify(payload))));
      s.ratchet = ratchet.toJSON();
      this.ks.save(); // persist advanced chain BEFORE the ciphertext leaves the device
      const envelope = { header: b64.enc(header), ciphertext: b64.enc(ciphertext) };
      if (s.pendingX3dh) envelope.x3dh = s.pendingX3dh;
      const frame = { type: 'send', id, to: peerId, ts: sentAt, envelope };
      const esc = await this._escrowInfo();
      if (esc.mode === 'journal') frame.journal = this._seal(sodium.utf8(JSON.stringify(payload)), esc.publicKey);
      const ack = new Promise((resolve, reject) => {
        const timer = setTimeout(() => { this._pendingSends.delete(id); reject(new Error('send timed out')); }, SEND_TIMEOUT_MS);
        this._pendingSends.set(id, { resolve: (x) => { clearTimeout(timer); resolve(x); }, reject: (e) => { clearTimeout(timer); reject(e); } });
      });
      this.ws.send(JSON.stringify(frame));
      return ack;
    });
  }

  typing(peerId, state = true) { this.ws.send(JSON.stringify({ type: 'typing', to: peerId, state })); }

  _decryptWith(sessionObj, envelope) {
    const r = DoubleRatchet.fromJSON(sessionObj.ratchet);
    const pt = r.decrypt(b64.dec(envelope.header), b64.dec(envelope.ciphertext));
    sessionObj.ratchet = r.toJSON();
    sessionObj.pendingX3dh = null; // peer has replied => it has our session; stop sending X3DH header
    return pt;
  }

  _decrypt(from, envelope) {
    const list = this._sessions(from);
    if (envelope.x3dh) {
      const match = list.find((s) => s.ephemeral === envelope.x3dh.ephemeralKey);
      if (match) { const pt = this._decryptWith(match, envelope); this._promote(from, match); return pt; }
      // New inbound session.
      const pin = this._checkTrust(from, envelope.x3dh.identityKey);
      const spks = this.ks.get('spks'); const opks = this.ks.get('opks');
      const kp = (o) => (o ? { publicKey: b64.dec(o.publicKey), privateKey: b64.dec(o.privateKey) } : null);
      const r = x3dh.respond(this.identity(), envelope.x3dh, {
        signedPreKey: (id) => (spks[id] ? { keyId: id, ...kp(spks[id]) } : null),
        oneTimePreKey: (id) => kp(opks[id]),
      });
      const ratchet = DoubleRatchet.initResponder(r.sharedKey, r.signedPreKey, r.associatedData);
      const pt = ratchet.decrypt(b64.dec(envelope.header), b64.dec(envelope.ciphertext));
      pin(); // TOFU: pin only after the message authenticated
      // Success: the OPK has done its job; delete the private key forever (one-time use).
      if (envelope.x3dh.oneTimePreKeyId !== null) delete opks[envelope.x3dh.oneTimePreKeyId];
      this._promote(from, { ratchet: ratchet.toJSON(), ephemeral: envelope.x3dh.ephemeralKey, pendingX3dh: null, createdAt: Date.now() });
      return pt;
    }
    for (const s of list) {
      try { const pt = this._decryptWith(s, envelope); this._promote(from, s); return pt; } catch { /* try next */ }
    }
    throw new Error('no session could decrypt message');
  }

  _onMessage(m) {
    return this._serialized(async () => {
      const seen = this.ks.get('seen');
      if (seen.includes(m.id)) { this._ack(m.id, 'ok'); return; } // redelivery after lost ack
      let status = 'ok';
      try {
        const pt = this._decrypt(m.from, m.envelope);
        const payload = JSON.parse(new TextDecoder().decode(unpad(pt)));
        if (payload.from !== m.from || payload.to !== this.userId) throw new Error('sender/recipient binding mismatch');
        seen.push(m.id); if (seen.length > SEEN_IDS) seen.splice(0, seen.length - SEEN_IDS);
        this.ks.save(); // commit ratchet state before acknowledging (ack => server deletes ciphertext)
        this.emit('message', { id: m.id, from: m.from, body: payload.body, sentAt: payload.sentAt });
      } catch (e) {
        status = 'failed';
        this.emit('decrypt_error', { id: m.id, from: m.from, error: e });
      }
      this._ack(m.id, status);
    });
  }

  _ack(id, status) { if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ type: 'ack', id, status })); }

  // ---------------- websocket ----------------
  connect() {
    const url = `${this.baseUrl.replace(/^http/, 'ws')}/ws`;
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, this.wsOptions);
      this.ws = ws;
      ws.on('open', () => ws.send(JSON.stringify({ type: 'auth', token: this.auth.accessToken })));
      ws.on('message', (data) => {
        const m = JSON.parse(data.toString());
        switch (m.type) {
          case 'ready': resolve(m); this.emit('ready', m); break;
          case 'message': this._onMessage(m); break;
          case 'sent': { const p = this._pendingSends.get(m.id); if (p) { this._pendingSends.delete(m.id); p.resolve(m.id); } break; }
          case 'error': {
            const p = m.ref && this._pendingSends.get(m.ref);
            if (p) { this._pendingSends.delete(m.ref); p.reject(Object.assign(new Error(m.code), { code: m.code })); } else this.emit('server_error', m);
            break;
          }
          case 'prekeys_low': this.emit('prekeys_low', m); this.maintainKeys().catch((e) => this.emit('error', e)); break;
          default: this.emit(m.type, m); // receipt, presence, typing, identity_changed, reauthed
        }
      });
      ws.on('close', (code, reason) => { this.emit('close', { code, reason: reason.toString() }); reject(new Error(`closed ${code}`)); });
      ws.on('error', reject);
    });
  }

  close() { clearTimeout(this._refreshTimer); if (this.ws) this.ws.close(); }
}

module.exports = { ChatClient, IdentityChangedError };
