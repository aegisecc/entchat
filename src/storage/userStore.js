'use strict';
const crypto = require('node:crypto');

class UserStore {
  constructor(db) { this.db = db; }
  create({ username, passwordHash, role = 'user' }) {
    const id = crypto.randomUUID();
    this.db.prepare('INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?,?,?,?,?)')
      .run(id, username, passwordHash, role, Date.now());
    return this.byId(id);
  }
  byId(id) { return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) || null; }
  byUsername(u) { return this.db.prepare('SELECT * FROM users WHERE username = ?').get(u) || null; }
  directory() { return this.db.prepare('SELECT id, username FROM users WHERE active = 1 ORDER BY username').all(); }
  count() { return this.db.prepare('SELECT COUNT(*) AS n FROM users').get().n; }
  setActive(id, active) { this.db.prepare('UPDATE users SET active = ? WHERE id = ?').run(active ? 1 : 0, id); }
  recordFailure(id, maxFailed) {
    const u = this.byId(id);
    const failed = u.failed_logins + 1;
    // Exponential lockout once the threshold is reached: 1, 2, 4 ... min, capped at 1 h.
    const lockMs = failed >= maxFailed ? Math.min(60, 2 ** (failed - maxFailed)) * 60_000 : 0;
    this.db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?').run(failed, lockMs ? Date.now() + lockMs : 0, id);
  }
  resetFailures(id) { this.db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(id); }
  setTotp(id, { secretEnc, enabled }) {
    this.db.prepare('UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, totp_last_step = 0 WHERE id = ?').run(secretEnc, enabled ? 1 : 0, id);
  }
  setTotpLastStep(id, step) { this.db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, id); }
}

module.exports = { UserStore };
