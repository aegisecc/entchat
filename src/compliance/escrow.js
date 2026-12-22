'use strict';
/**
 * Key escrow (OPTIONAL, OFF BY DEFAULT). Read docs/THREAT_MODEL.md §6 before enabling.
 *
 * Modes:
 *  - 'identity': clients seal their identity private key and each signed-prekey private
 *    key to the organisation's escrow public key (`crypto_box_seal`: anonymous
 *    X25519 + XSalsa20-Poly1305 sealed box). This allows lawful impersonation / MITM of
 *    FUTURE sessions and decryption of X3DH initial messages that did not use an OPK; it
 *    does NOT expose established ratchet traffic (those keys are ephemeral).
 *  - 'journal': in addition, the sender's client seals every outgoing plaintext to the
 *    escrow public key and the server retains it per JOURNAL_RETENTION_DAYS. This is the
 *    only mode that satisfies "produce message content on legal demand", and it
 *    completely forgoes forward secrecy with respect to the escrow key holder.
 *
 * The escrow PRIVATE key is never on the server (generate it offline with
 * scripts/escrow-keygen.js). Releasing a sealed blob additionally requires approval by
 * ESCROW_APPROVALS distinct admins (dual control), and every step is audit-logged.
 */
const crypto = require('node:crypto');
const { tx } = require('../storage/db');

class EscrowError extends Error {}

class EscrowService {
  constructor({ db, config, audit }) { Object.assign(this, { db, config, audit }); }

  get enabled() { return this.config.escrowMode !== 'none'; }

  publicInfo() {
    return { mode: this.config.escrowMode, publicKey: this.enabled ? this.config.escrowPublicKey : null };
  }

  deposit(userId, { kind, keyId, sealed }) {
    if (!this.enabled) throw new EscrowError('escrow disabled');
    if (!['identity', 'signed_prekey'].includes(kind)) throw new EscrowError('invalid kind');
    if (typeof sealed !== 'string' || sealed.length > 4096) throw new EscrowError('invalid sealed blob');
    this.db.prepare('INSERT OR REPLACE INTO escrow_keys (user_id, kind, key_id, sealed, created_at) VALUES (?,?,?,?,?)')
      .run(userId, kind, Number(keyId) || 0, sealed, Date.now());
    this.audit.log('escrow.deposit', { actorId: userId, subjectId: userId, details: { kind, keyId } });
  }

  hasIdentityDeposit(userId) {
    return !!this.db.prepare("SELECT 1 FROM escrow_keys WHERE user_id = ? AND kind = 'identity'").get(userId);
  }

  request(adminId, targetUserId, reason) {
    if (!reason || reason.length < 10) throw new EscrowError('a documented legal reason (>=10 chars) is required');
    const id = crypto.randomUUID();
    this.db.prepare('INSERT INTO escrow_requests (id, target_user_id, requested_by, reason, created_at) VALUES (?,?,?,?,?)').run(id, targetUserId, adminId, reason, Date.now());
    this.audit.log('escrow.request', { actorId: adminId, subjectId: targetUserId, details: { requestId: id, reason } });
    return { id, status: 'pending' };
  }

  approve(adminId, requestId) {
    return tx(this.db, () => {
      const r = this.db.prepare('SELECT * FROM escrow_requests WHERE id = ?').get(requestId);
      if (!r) throw new EscrowError('no such request');
      if (r.requested_by === adminId) throw new EscrowError('requester cannot approve their own request');
      this.db.prepare('INSERT OR IGNORE INTO escrow_approvals (request_id, admin_id, approved_at) VALUES (?,?,?)').run(requestId, adminId, Date.now());
      // requester counts as one party; approvals by others make up the rest
      const n = this.db.prepare('SELECT COUNT(*) AS n FROM escrow_approvals WHERE request_id = ?').get(requestId).n + 1;
      const status = n >= this.config.escrowApprovals ? 'approved' : 'pending';
      this.db.prepare('UPDATE escrow_requests SET status = ? WHERE id = ?').run(status, requestId);
      this.audit.log('escrow.approve', { actorId: adminId, subjectId: r.target_user_id, details: { requestId, approvals: n, status } });
      return { id: requestId, status, approvals: n };
    });
  }

  release(adminId, requestId) {
    const r = this.db.prepare('SELECT * FROM escrow_requests WHERE id = ?').get(requestId);
    if (!r || r.status !== 'approved') throw new EscrowError('request not approved');
    const keys = this.db.prepare('SELECT kind, key_id, sealed, created_at FROM escrow_keys WHERE user_id = ?').all(r.target_user_id);
    const journal = this.config.escrowMode === 'journal'
      ? this.db.prepare('SELECT id, sender_id, recipient_id, sealed, created_at FROM compliance_journal WHERE sender_id = ? OR recipient_id = ? ORDER BY created_at').all(r.target_user_id, r.target_user_id)
      : [];
    this.db.prepare("UPDATE escrow_requests SET status = 'released' WHERE id = ?").run(requestId);
    this.audit.log('escrow.release', { actorId: adminId, subjectId: r.target_user_id, details: { requestId, keyCount: keys.length, journalCount: journal.length } });
    return { targetUserId: r.target_user_id, keys, journal };
  }
}

module.exports = { EscrowService, EscrowError };
