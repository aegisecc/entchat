'use strict';
/**
 * WebSocket relay. Responsibilities: authenticate, route opaque ciphertext envelopes,
 * queue for offline recipients, delivery receipts, presence/typing (metadata only).
 *
 * Protocol (JSON frames):
 *   C->S {type:'auth', token}                         must be first frame, within 5 s
 *   C->S {type:'send', id, to, ts, envelope, journal?} id = client message id (replay key)
 *   S->C {type:'sent', id, serverId}
 *   S->C {type:'message', id(serverId), from, envelope, sentAt}
 *   C->S {type:'ack', id(serverId), status:'ok'|'failed'}
 *   S->C {type:'receipt', id(clientMsgId), to, status, deliveredAt}
 *   C->S {type:'typing', to, state:boolean}           S->C {type:'typing', from, state}
 *   S->C {type:'presence', userId, online}
 *   C->S {type:'reauth', token}                       refresh before access token expiry
 *   S->C {type:'prekeys_low', remaining} | {type:'identity_changed', userId} | {type:'error', code, ref?}
 *
 * Why the token is sent in the first frame rather than the URL: query strings end up in
 * proxy/access logs, and browsers cannot set Authorization headers on WebSocket upgrades.
 */
const { WebSocketServer } = require('ws');
const { TokenBucket } = require('./rateLimit');
const v = require('./validate');
const { ReplayError } = require('../storage/messageStore');

const AUTH_TIMEOUT_MS = 5000;

class ChatWsServer {
  constructor({ server, config, svc }) {
    this.config = config; this.svc = svc;
    this.sockets = new Map(); // userId -> Set<ws>
    this.total = 0;
    this.wss = new WebSocketServer({
      server, path: '/ws', maxPayload: config.wsMaxPayload, perMessageDeflate: false, // deflate off: CRIME/BREACH-style length leaks + zip-bomb DoS
      verifyClient: ({ origin }, cb) => {
        if (this.total >= config.wsMaxConnections) return cb(false, 503, 'server busy');
        // CSWSH defence: browsers always send Origin; enforce allowlist when configured.
        if (config.allowedOrigins.length && origin && !config.allowedOrigins.includes(origin)) return cb(false, 403, 'origin not allowed');
        return cb(true);
      },
    });
    this.wss.on('connection', (ws, req) => this._onConnection(ws, req));
    this.heartbeat = setInterval(() => this._heartbeat(), 30_000);
    this.heartbeat.unref();
  }

  _send(ws, obj) { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); }
  sendToUser(userId, obj) { for (const ws of this.sockets.get(userId) || []) this._send(ws, obj); }
  isOnline(userId) { return (this.sockets.get(userId) || new Set()).size > 0; }

  disconnectUser(userId, code = 4401, reason = 'session ended') {
    for (const ws of this.sockets.get(userId) || []) ws.close(code, reason);
  }
  disconnectSession(sid) {
    for (const set of this.sockets.values()) for (const ws of set) if (ws.auth && ws.auth.sid === sid) ws.close(4401, 'logged out');
  }

  _broadcastPresence(userId, online) {
    for (const [uid] of this.sockets) if (uid !== userId) this.sendToUser(uid, { type: 'presence', userId, online });
  }

  _onConnection(ws, req) {
    this.total += 1;
    ws.isAlive = true;
    ws.bucket = new TokenBucket({ ratePerSec: this.config.wsMsgRatePerSec, burst: this.config.wsMsgRatePerSec * 2 });
    ws.ip = req.socket.remoteAddress;
    const authTimer = setTimeout(() => ws.close(4401, 'auth timeout'), AUTH_TIMEOUT_MS);
    ws.on('pong', () => { ws.isAlive = true; });
    ws.on('message', (data, isBinary) => {
      if (isBinary) return ws.close(1003, 'text frames only');
      if (!ws.bucket.take()) { ws.close(4429, 'rate limited'); return undefined; }
      let msg;
      try { msg = JSON.parse(data.toString('utf8')); } catch { return this._send(ws, { type: 'error', code: 'bad_json' }); }
      try {
        if (!ws.auth) {
          if (msg.type !== 'auth') return ws.close(4401, 'auth required');
          clearTimeout(authTimer);
          return this._authenticate(ws, msg.token);
        }
        return this._handle(ws, msg);
      } catch (e) {
        return this._send(ws, { type: 'error', code: e instanceof v.ValidationError ? 'bad_request' : 'internal', message: e instanceof v.ValidationError ? e.message : undefined, ref: msg && msg.id });
      }
    });
    ws.on('close', () => {
      clearTimeout(authTimer); clearTimeout(ws.expiryTimer);
      this.total -= 1;
      if (ws.auth) {
        const set = this.sockets.get(ws.auth.userId);
        if (set) { set.delete(ws); if (set.size === 0) { this.sockets.delete(ws.auth.userId); this._broadcastPresence(ws.auth.userId, false); } }
      }
    });
    ws.on('error', () => ws.terminate());
  }

  _setExpiry(ws) {
    clearTimeout(ws.expiryTimer);
    const ms = ws.auth.exp * 1000 - Date.now();
    ws.expiryTimer = setTimeout(() => ws.close(4401, 'token expired'), Math.max(ms, 0));
    ws.expiryTimer.unref();
  }

  _authenticate(ws, token) {
    let auth;
    try { auth = this.svc.tokens.verifyAccess(String(token)); } catch { return ws.close(4401, 'invalid token'); }
    const set = this.sockets.get(auth.userId) || new Set();
    if (set.size >= this.config.wsMaxConnectionsPerUser) return ws.close(4429, 'too many connections');
    ws.auth = auth;
    this._setExpiry(ws);
    const wasOffline = set.size === 0;
    set.add(ws); this.sockets.set(auth.userId, set);
    this._send(ws, { type: 'ready', userId: auth.userId, online: [...this.sockets.keys()].filter((u) => u !== auth.userId) });
    if (wasOffline) this._broadcastPresence(auth.userId, true);
    // Flush queued ciphertext and receipts.
    for (const m of this.svc.messages.pendingFor(auth.userId)) this._send(ws, { type: 'message', id: m.id, from: m.senderId, envelope: m.envelope, sentAt: m.createdAt });
    for (const r of this.svc.messages.takeReceipts(auth.userId)) this._send(ws, { type: 'receipt', id: r.client_msg_id, to: r.recipient_id, status: r.status, deliveredAt: r.delivered_at });
    return undefined;
  }

  _handle(ws, msg) {
    // Re-validate on every frame: logout, deactivation or theft-detected revocation take
    // effect immediately on open sockets, not just at token expiry.
    const a = ws.auth;
    const user = this.svc.users.byId(a.userId);
    if (a.exp * 1000 <= Date.now() || this.svc.tokenStore.isJtiRevoked(a.jti)
      || !this.svc.tokenStore.sessionActive(a.sid) || !user || !user.active) return ws.close(4401, 'session revoked');
    const me = ws.auth.userId;
    switch (msg.type) {
      case 'send': return this._onSend(ws, me, msg);
      case 'ack': return this._onAck(me, msg);
      case 'typing': {
        const to = v.uuidish(msg.to, 'to');
        return this.sendToUser(to, { type: 'typing', from: me, state: !!msg.state });
      }
      case 'reauth': {
        let auth;
        try { auth = this.svc.tokens.verifyAccess(String(msg.token)); } catch { return ws.close(4401, 'invalid token'); }
        if (auth.userId !== me) return ws.close(4401, 'user mismatch');
        ws.auth = auth; this._setExpiry(ws);
        return this._send(ws, { type: 'reauthed', exp: auth.exp });
      }
      case 'ping': return this._send(ws, { type: 'pong' });
      default: return this._send(ws, { type: 'error', code: 'unknown_type' });
    }
  }

  _onSend(ws, me, msg) {
    const id = v.uuidish(msg.id, 'id');
    const to = v.uuidish(msg.to, 'to');
    // Freshness: reject frames whose client timestamp is outside the replay window, so the
    // (sender,id) dedupe table only has to cover that window.
    const skew = Math.abs(Date.now() - Number(msg.ts));
    if (!Number.isFinite(skew) || skew > this.config.replayWindowSec * 1000) return this._send(ws, { type: 'error', code: 'stale', ref: id });
    const envelope = v.envelope(msg.envelope);
    const recipient = this.svc.users.byId(to);
    if (!recipient || !recipient.active) return this._send(ws, { type: 'error', code: 'recipient_unavailable', ref: id });
    if (this.config.escrowMode === 'journal') {
      if (typeof msg.journal !== 'string' || msg.journal.length > 64 * 1024) return this._send(ws, { type: 'error', code: 'journal_required', ref: id });
      v.bytes(msg.journal, undefined, 'journal');
    }
    let stored;
    try { stored = this.svc.messages.store({ senderId: me, recipientId: to, clientMsgId: id, envelope }); } catch (e) {
      if (e instanceof ReplayError) return this._send(ws, { type: 'error', code: 'replay', ref: id });
      throw e;
    }
    if (this.config.escrowMode === 'journal') this.svc.messages.addJournal({ senderId: me, recipientId: to, sealed: msg.journal });
    this.svc.audit.log('message.stored', { actorId: me, subjectId: to, messageId: stored.id, details: { clientMsgId: id, size: envelope.ciphertext.length, prekey: !!envelope.x3dh } });
    this._send(ws, { type: 'sent', id, serverId: stored.id });
    this.sendToUser(to, { type: 'message', id: stored.id, from: me, envelope, sentAt: stored.createdAt });
    return undefined;
  }

  _onAck(me, msg) {
    const id = v.uuidish(msg.id, 'id');
    const status = msg.status === 'failed' ? 'failed' : 'delivered';
    const row = this.svc.messages.acknowledge(id, me); // deletes ciphertext server-side
    if (!row) return;
    this.svc.audit.log('message.delivered', { actorId: me, subjectId: row.sender_id, messageId: id, details: { status } });
    const receipt = { type: 'receipt', id: row.client_msg_id, to: me, status, deliveredAt: Date.now() };
    if (this.isOnline(row.sender_id)) this.sendToUser(row.sender_id, receipt);
    else this.svc.messages.addReceipt({ senderId: row.sender_id, recipientId: me, clientMsgId: row.client_msg_id, status });
  }

  _heartbeat() {
    for (const ws of this.wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false; ws.ping();
    }
  }

  close() {
    clearInterval(this.heartbeat);
    for (const ws of this.wss.clients) ws.terminate();
    return new Promise((r) => this.wss.close(() => r()));
  }
}

module.exports = { ChatWsServer };
