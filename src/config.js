'use strict';
/**
 * Central configuration. Everything security-relevant is validated at startup so a
 * misconfiguration fails loudly instead of silently weakening the deployment.
 */
const env = process.env;

function bool(v, d = false) { return v === undefined ? d : /^(1|true|yes)$/i.test(v); }
function int(v, d) { const n = v === undefined ? d : Number.parseInt(v, 10); if (!Number.isFinite(n)) throw new Error(`invalid integer: ${v}`); return n; }

function loadConfig(overrides = {}) {
  const c = {
    nodeEnv: env.NODE_ENV || 'development',
    port: int(env.PORT, 8443),
    host: env.HOST || '0.0.0.0',
    dbFile: env.DB_FILE || './data/chat.db',

    // Transport. Production requires TLS here, or an explicit statement that a
    // TLS-terminating proxy sits in front (TLS_TERMINATED_UPSTREAM=true).
    tlsCertFile: env.TLS_CERT_FILE,
    tlsKeyFile: env.TLS_KEY_FILE,
    tlsTerminatedUpstream: bool(env.TLS_TERMINATED_UPSTREAM),
    allowInsecureTransport: bool(env.ALLOW_INSECURE_TRANSPORT),
    allowedOrigins: (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),

    // Auth
    jwtSecret: env.JWT_SECRET,
    jwtSecretPrevious: env.JWT_SECRET_PREVIOUS, // verify-only, during rotation (<= access TTL + refresh window)
    jwtIssuer: env.JWT_ISSUER || 'entchat',
    accessTokenTtlSec: int(env.ACCESS_TOKEN_TTL_SEC, 15 * 60),
    refreshTokenTtlSec: int(env.REFRESH_TOKEN_TTL_SEC, 7 * 24 * 3600),
    bcryptCost: int(env.BCRYPT_COST, 12),
    totpEncryptionKey: env.TOTP_ENCRYPTION_KEY, // 32-byte hex; encrypts TOTP secrets at rest
    totpIssuer: env.TOTP_ISSUER || 'EntChat',
    allowSelfRegistration: bool(env.ALLOW_SELF_REGISTRATION, false),
    maxFailedLogins: int(env.MAX_FAILED_LOGINS, 5),
    bootstrapAdminUser: env.BOOTSTRAP_ADMIN_USERNAME,
    bootstrapAdminPassword: env.BOOTSTRAP_ADMIN_PASSWORD,

    // Compliance
    retentionDays: int(env.MESSAGE_RETENTION_DAYS, 30), // undelivered ciphertext auto-deletion
    auditRetentionDays: int(env.AUDIT_RETENTION_DAYS, 365),
    journalRetentionDays: int(env.JOURNAL_RETENTION_DAYS, 2555), // ~7y default for journal mode
    retentionSweepMs: int(env.RETENTION_SWEEP_MS, 60 * 60 * 1000),
    escrowMode: env.ESCROW_MODE || 'none', // none | identity | journal
    escrowPublicKey: env.ESCROW_PUBLIC_KEY, // base64url X25519 public key; private key held OFFLINE
    escrowApprovals: int(env.ESCROW_APPROVALS, 2), // distinct admins required to release escrow

    // Abuse limits
    wsMaxPayload: int(env.WS_MAX_PAYLOAD, 64 * 1024),
    wsMaxConnectionsPerUser: int(env.WS_MAX_CONN_PER_USER, 5),
    wsMaxConnections: int(env.WS_MAX_CONN, 10000),
    wsMsgRatePerSec: int(env.WS_MSG_RATE, 20),
    bundleFetchPerHour: int(env.BUNDLE_FETCH_PER_HOUR, 60),
    replayWindowSec: int(env.REPLAY_WINDOW_SEC, 300),
    ...overrides,
  };
  validate(c);
  return c;
}

function validate(c) {
  const prod = c.nodeEnv === 'production';
  if (!c.jwtSecret || Buffer.byteLength(c.jwtSecret) < 32) throw new Error('JWT_SECRET must be set and >= 32 bytes');
  if (!c.totpEncryptionKey || !/^[0-9a-f]{64}$/i.test(c.totpEncryptionKey)) throw new Error('TOTP_ENCRYPTION_KEY must be 64 hex chars (32 bytes)');
  if (c.bcryptCost < 12) throw new Error('BCRYPT_COST must be >= 12');
  if (c.accessTokenTtlSec > 15 * 60) throw new Error('ACCESS_TOKEN_TTL_SEC must be <= 900 (15 min)');
  if (!['none', 'identity', 'journal'].includes(c.escrowMode)) throw new Error('ESCROW_MODE must be none|identity|journal');
  if (c.escrowMode !== 'none' && !c.escrowPublicKey) throw new Error('ESCROW_PUBLIC_KEY required when escrow is enabled');
  if (c.escrowApprovals < 2) throw new Error('ESCROW_APPROVALS must be >= 2 (dual control)');
  const hasTls = c.tlsCertFile && c.tlsKeyFile;
  if (!hasTls && !c.tlsTerminatedUpstream && !c.allowInsecureTransport) {
    throw new Error('TLS required: set TLS_CERT_FILE/TLS_KEY_FILE, or TLS_TERMINATED_UPSTREAM=true behind a TLS proxy');
  }
  if (prod && c.allowInsecureTransport) throw new Error('ALLOW_INSECURE_TRANSPORT is forbidden in production');
  if (prod && c.allowedOrigins.length === 0) throw new Error('ALLOWED_ORIGINS must be set in production');
}

module.exports = { loadConfig };
