'use strict';
/**
 * SQLite persistence via Node's built-in `node:sqlite` (no native addon to supply-chain).
 * Server-side data is by design non-secret with respect to message content: public keys,
 * ciphertext envelopes, salted bcrypt hashes, hashed refresh tokens and metadata.
 * Still, deploy the DB file on an encrypted volume: metadata is sensitive (see threat model T9).
 */
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON; -- overwrite deleted ciphertext/tokens on disk

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  active INTEGER NOT NULL DEFAULT 1,
  totp_secret_enc TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,               -- refresh-token family id, also 'sid' claim in access JWTs
  user_id TEXT NOT NULL REFERENCES users(id),
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash TEXT PRIMARY KEY,       -- SHA-256 of the opaque token; raw token never stored
  session_id TEXT NOT NULL REFERENCES sessions(id),
  used INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_jti (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS identity_keys (
  user_id TEXT PRIMARY KEY REFERENCES users(id),
  identity_key TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_prekeys (
  user_id TEXT NOT NULL REFERENCES users(id),
  key_id INTEGER NOT NULL,
  public_key TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, key_id)
);
CREATE TABLE IF NOT EXISTS one_time_prekeys (
  user_id TEXT NOT NULL REFERENCES users(id),
  key_id INTEGER NOT NULL,
  public_key TEXT NOT NULL,
  PRIMARY KEY (user_id, key_id)
);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  client_msg_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  envelope TEXT NOT NULL,            -- ciphertext + ratchet header; never plaintext
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, created_at);
CREATE TABLE IF NOT EXISTS seen_client_ids (  -- transport-level replay window
  sender_id TEXT NOT NULL,
  client_msg_id TEXT NOT NULL,
  seen_at INTEGER NOT NULL,
  PRIMARY KEY (sender_id, client_msg_id)
);
CREATE TABLE IF NOT EXISTS receipts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  client_msg_id TEXT NOT NULL,
  status TEXT NOT NULL,
  delivered_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  event TEXT NOT NULL,
  actor_id TEXT,
  subject_id TEXT,
  message_id TEXT,
  details TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS escrow_keys (
  user_id TEXT NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL CHECK (kind IN ('identity','signed_prekey')),
  key_id INTEGER NOT NULL,
  sealed TEXT NOT NULL,              -- crypto_box_seal to the OFFLINE escrow public key
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, kind, key_id)
);
CREATE TABLE IF NOT EXISTS escrow_requests (
  id TEXT PRIMARY KEY,
  target_user_id TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS escrow_approvals (
  request_id TEXT NOT NULL REFERENCES escrow_requests(id),
  admin_id TEXT NOT NULL,
  approved_at INTEGER NOT NULL,
  PRIMARY KEY (request_id, admin_id)
);
CREATE TABLE IF NOT EXISTS compliance_journal (
  id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  sealed TEXT NOT NULL,              -- plaintext sealed to escrow key by the SENDER's client
  created_at INTEGER NOT NULL
);
`;

function openDb(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(SCHEMA);
  return db;
}

/** Run fn inside a transaction (node:sqlite has no helper). */
function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

module.exports = { openDb, tx };
