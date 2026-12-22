'use strict';
/**
 * Ciphertext store for asynchronous delivery. Rows are deleted as soon as the recipient
 * acknowledges delivery, and in any case by the retention sweep.
 */
const crypto = require('node:crypto');
const { tx } = require('./db');

class ReplayError extends Error {}

class MessageStore {
  constructor(db) { this.db = db; }

  /**
   * Store an envelope. (sender, clientMsgId) must be unique inside the replay window, so
   * a captured WebSocket frame re-sent by an attacker is rejected at the transport layer.
   * (The ratchet independently rejects replays cryptographically.)
   */
  store({ senderId, recipientId, clientMsgId, envelope }) {
    const id = crypto.randomUUID();
    const now = Date.now();
    return tx(this.db, () => {
      const r = this.db.prepare('INSERT OR IGNORE INTO seen_client_ids (sender_id, client_msg_id, seen_at) VALUES (?,?,?)').run(senderId, clientMsgId, now);
      if (r.changes === 0) throw new ReplayError('duplicate message id');
      this.db.prepare('INSERT INTO messages (id, client_msg_id, sender_id, recipient_id, envelope, created_at) VALUES (?,?,?,?,?,?)')
        .run(id, clientMsgId, senderId, recipientId, JSON.stringify(envelope), now);
      return { id, createdAt: now };
    });
  }

  pendingFor(recipientId) {
    return this.db.prepare('SELECT id, client_msg_id, sender_id, envelope, created_at FROM messages WHERE recipient_id = ? ORDER BY created_at, rowid').all(recipientId)
      .map((r) => ({ id: r.id, clientMsgId: r.client_msg_id, senderId: r.sender_id, envelope: JSON.parse(r.envelope), createdAt: r.created_at }));
  }

  /** Delete on ack; only the addressed recipient may acknowledge. */
  acknowledge(id, recipientId) {
    return this.db.prepare('DELETE FROM messages WHERE id = ? AND recipient_id = ? RETURNING sender_id, client_msg_id').get(id, recipientId) || null;
  }

  addReceipt({ senderId, recipientId, clientMsgId, status }) {
    this.db.prepare('INSERT INTO receipts (sender_id, recipient_id, client_msg_id, status, delivered_at) VALUES (?,?,?,?,?)').run(senderId, recipientId, clientMsgId, status, Date.now());
  }

  takeReceipts(senderId) {
    return tx(this.db, () => this.db.prepare('DELETE FROM receipts WHERE sender_id = ? RETURNING recipient_id, client_msg_id, status, delivered_at').all(senderId));
  }

  addJournal({ senderId, recipientId, sealed }) {
    this.db.prepare('INSERT INTO compliance_journal (id, sender_id, recipient_id, sealed, created_at) VALUES (?,?,?,?,?)').run(crypto.randomUUID(), senderId, recipientId, sealed, Date.now());
  }

  purgeOlderThan(cutoffMs) {
    const m = this.db.prepare('DELETE FROM messages WHERE created_at < ?').run(cutoffMs).changes;
    const r = this.db.prepare('DELETE FROM receipts WHERE delivered_at < ?').run(cutoffMs).changes;
    return { messages: m, receipts: r };
  }

  purgeReplayWindow(cutoffMs) { return this.db.prepare('DELETE FROM seen_client_ids WHERE seen_at < ?').run(cutoffMs).changes; }
  purgeJournal(cutoffMs) { return this.db.prepare('DELETE FROM compliance_journal WHERE created_at < ?').run(cutoffMs).changes; }
}

module.exports = { MessageStore, ReplayError };
