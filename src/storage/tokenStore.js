'use strict';
const crypto = require('node:crypto');
const { tx } = require('./db');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

/**
 * Server-side session + refresh-token state.
 *  - Refresh tokens are 256-bit random opaque strings; only their SHA-256 is stored, so a
 *    DB read does not yield usable tokens.
 *  - Rotation: each refresh token is single-use. Presenting an already-used token means
 *    it was copied (theft) => the entire session family is revoked.
 *  - revoked_jti is the access-token revocation list (logout before 15-min expiry).
 */
class TokenStore {
  constructor(db) { this.db = db; }

  createSession(userId, ttlSec) {
    const id = crypto.randomUUID();
    const exp = Date.now() + ttlSec * 1000;
    this.db.prepare('INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?,?,?,?)').run(id, userId, Date.now(), exp);
    return { id, expiresAt: exp };
  }

  issueRefresh(sessionId, ttlSec) {
    const token = crypto.randomBytes(32).toString('base64url');
    this.db.prepare('INSERT INTO refresh_tokens (token_hash, session_id, expires_at) VALUES (?,?,?)').run(sha256(token), sessionId, Date.now() + ttlSec * 1000);
    return token;
  }

  /** Returns { session } on success, { reuse: session } on detected reuse, or null. */
  consumeRefresh(token) {
    return tx(this.db, () => {
      const row = this.db.prepare('SELECT r.*, s.user_id, s.revoked FROM refresh_tokens r JOIN sessions s ON s.id = r.session_id WHERE r.token_hash = ?').get(sha256(token));
      if (!row) return null;
      if (row.used) {
        this.db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(row.session_id);
        return { reuse: { id: row.session_id, userId: row.user_id } };
      }
      if (row.revoked || row.expires_at < Date.now()) return null;
      this.db.prepare('UPDATE refresh_tokens SET used = 1 WHERE token_hash = ?').run(row.token_hash);
      return { session: { id: row.session_id, userId: row.user_id } };
    });
  }

  sessionActive(sessionId) {
    const s = this.db.prepare('SELECT revoked, expires_at FROM sessions WHERE id = ?').get(sessionId);
    return !!s && !s.revoked && s.expires_at > Date.now();
  }

  revokeSession(sessionId) { this.db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(sessionId); }
  revokeAllForUser(userId) { this.db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ?').run(userId); }

  revokeJti(jti, expiresAtMs) { this.db.prepare('INSERT OR IGNORE INTO revoked_jti (jti, expires_at) VALUES (?,?)').run(jti, expiresAtMs); }
  isJtiRevoked(jti) { return !!this.db.prepare('SELECT 1 FROM revoked_jti WHERE jti = ?').get(jti); }

  purgeExpired(now = Date.now()) {
    this.db.prepare('DELETE FROM revoked_jti WHERE expires_at < ?').run(now);
    this.db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?').run(now);
  }
}

module.exports = { TokenStore, sha256 };
