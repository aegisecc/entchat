'use strict';
/**
 * Tamper-evident audit log (metadata only).
 *
 * Every entry stores hash = SHA-256(prev_hash || canonical(entry)). Modifying, deleting or
 * reordering a historic row breaks the chain, which `verify()` detects. This does not stop
 * a DB superuser from rewriting the whole chain - for that, ship entries to a WORM sink
 * (S3 Object Lock, SIEM) and periodically anchor the head hash externally (see README).
 *
 * The API deliberately has no field for message content and rejects detail keys that
 * look like content, so plaintext/ciphertext cannot be logged by accident.
 */
const crypto = require('node:crypto');

const GENESIS = '0'.repeat(64);
const FORBIDDEN_DETAIL_KEYS = /^(plaintext|ciphertext|content|body|text|message|envelope|password|token|secret|privatekey)$/i;

function canonical(e) {
  return JSON.stringify([e.ts, e.event, e.actor_id, e.subject_id, e.message_id, e.details]);
}

class AuditLog {
  constructor(db, { sink } = {}) {
    this.db = db;
    this.sink = sink; // optional fn(entry) for forwarding to SIEM/WORM storage
  }

  log(event, { actorId = null, subjectId = null, messageId = null, details = null } = {}) {
    if (details) {
      for (const k of Object.keys(details)) if (FORBIDDEN_DETAIL_KEYS.test(k)) throw new Error(`audit detail key "${k}" is not allowed`);
    }
    const head = this.db.prepare('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1').get();
    const entry = { ts: Date.now(), event, actor_id: actorId, subject_id: subjectId, message_id: messageId, details: details ? JSON.stringify(details) : null };
    const prev = head ? head.hash : GENESIS;
    const hash = crypto.createHash('sha256').update(prev).update(canonical(entry)).digest('hex');
    this.db.prepare('INSERT INTO audit_log (ts, event, actor_id, subject_id, message_id, details, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)')
      .run(entry.ts, event, actorId, subjectId, messageId, entry.details, prev, hash);
    if (this.sink) { try { this.sink({ ...entry, prev_hash: prev, hash }); } catch { /* sink failure must not block */ } }
    return hash;
  }

  query({ event, actorId, subjectId, since, until, limit = 100 } = {}) {
    const where = []; const args = [];
    if (event) { where.push('event = ?'); args.push(event); }
    if (actorId) { where.push('actor_id = ?'); args.push(actorId); }
    if (subjectId) { where.push('subject_id = ?'); args.push(subjectId); }
    if (since) { where.push('ts >= ?'); args.push(Number(since)); }
    if (until) { where.push('ts <= ?'); args.push(Number(until)); }
    args.push(Math.min(Number(limit) || 100, 1000));
    return this.db.prepare(`SELECT * FROM audit_log ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY seq DESC LIMIT ?`).all(...args)
      .map((r) => ({ ...r, details: r.details ? JSON.parse(r.details) : null }));
  }

  /** Recompute the chain. After retention pruning, verification starts at the oldest kept row. */
  verify() {
    let prev = null; let count = 0;
    for (const r of this.db.prepare('SELECT * FROM audit_log ORDER BY seq').iterate()) {
      if (prev !== null && r.prev_hash !== prev) return { ok: false, brokenAt: r.seq, count };
      const h = crypto.createHash('sha256').update(r.prev_hash).update(canonical(r)).digest('hex');
      if (h !== r.hash) return { ok: false, brokenAt: r.seq, count };
      prev = r.hash; count++;
    }
    return { ok: true, count, head: prev };
  }

  purgeOlderThan(cutoffMs) { return this.db.prepare('DELETE FROM audit_log WHERE ts < ?').run(cutoffMs).changes; }
}

module.exports = { AuditLog };
