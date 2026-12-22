'use strict';
/**
 * Public key bundle store. Holds ONLY public keys and SPK signatures.
 * OPK claiming is atomic (DELETE ... RETURNING inside a transaction) so one OPK can
 * never be handed to two initiators - reuse would weaken X3DH's one-time property.
 */
const { tx } = require('./db');

class KeyBundleStore {
  constructor(db) { this.db = db; }

  getIdentityKey(userId) {
    const r = this.db.prepare('SELECT identity_key FROM identity_keys WHERE user_id = ?').get(userId);
    return r ? r.identity_key : null;
  }

  /** Returns { changed: bool } so callers can audit identity-key replacement. */
  setIdentityKey(userId, identityKey) {
    const prev = this.getIdentityKey(userId);
    if (prev === identityKey) return { changed: false, isNew: false };
    tx(this.db, () => {
      this.db.prepare('INSERT INTO identity_keys (user_id, identity_key, updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET identity_key = excluded.identity_key, updated_at = excluded.updated_at')
        .run(userId, identityKey, Date.now());
      if (prev) { // a new identity invalidates every prekey signed by the old one
        this.db.prepare('DELETE FROM signed_prekeys WHERE user_id = ?').run(userId);
        this.db.prepare('DELETE FROM one_time_prekeys WHERE user_id = ?').run(userId);
      }
    });
    return { changed: !!prev, isNew: !prev };
  }

  addSignedPreKey(userId, { keyId, publicKey, signature }) {
    tx(this.db, () => {
      this.db.prepare('INSERT OR REPLACE INTO signed_prekeys (user_id, key_id, public_key, signature, created_at) VALUES (?,?,?,?,?)')
        .run(userId, keyId, publicKey, signature, Date.now());
      // Keep only the 2 most recent SPKs server-side (current + previous for in-flight sessions).
      this.db.prepare('DELETE FROM signed_prekeys WHERE user_id = ? AND key_id NOT IN (SELECT key_id FROM signed_prekeys WHERE user_id = ? ORDER BY created_at DESC, key_id DESC LIMIT 2)').run(userId, userId);
    });
  }

  currentSignedPreKey(userId) {
    return this.db.prepare('SELECT key_id, public_key, signature, created_at FROM signed_prekeys WHERE user_id = ? ORDER BY created_at DESC, key_id DESC LIMIT 1').get(userId) || null;
  }

  addOneTimePreKeys(userId, opks) {
    const stmt = this.db.prepare('INSERT OR IGNORE INTO one_time_prekeys (user_id, key_id, public_key) VALUES (?,?,?)');
    tx(this.db, () => { for (const k of opks) stmt.run(userId, k.keyId, k.publicKey); });
  }

  countOneTimePreKeys(userId) {
    return this.db.prepare('SELECT COUNT(*) AS n FROM one_time_prekeys WHERE user_id = ?').get(userId).n;
  }

  claimOneTimePreKey(userId) {
    return tx(this.db, () => this.db.prepare(
      'DELETE FROM one_time_prekeys WHERE rowid = (SELECT rowid FROM one_time_prekeys WHERE user_id = ? ORDER BY key_id LIMIT 1) RETURNING key_id, public_key',
    ).get(userId) || null);
  }

  /** Full bundle for X3DH; consumes one OPK if available (X3DH works without one). */
  fetchBundle(userId) {
    const identityKey = this.getIdentityKey(userId);
    const spk = this.currentSignedPreKey(userId);
    if (!identityKey || !spk) return null;
    const opk = this.claimOneTimePreKey(userId);
    return {
      identityKey,
      signedPreKey: { keyId: spk.key_id, publicKey: spk.public_key, signature: spk.signature },
      oneTimePreKey: opk ? { keyId: opk.key_id, publicKey: opk.public_key } : null,
    };
  }
}

module.exports = { KeyBundleStore };
