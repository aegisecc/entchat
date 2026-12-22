# EntChat: end-to-end encrypted enterprise chat

[![Tests](https://github.com/aegisecc/entchat/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisecc/entchat/actions/workflows/ci.yml)

EntChat is a Node.js chat server and reference client with Signal-style end-to-end encryption, built for business use with compliance requirements.

![EntChat demo: Alice and Bob exchange end-to-end encrypted messages](docs/screenshots/demo.png)

- **Key agreement:** X3DH, using Ed25519 and X25519 from libsodium.
- **Messaging:** the Double Ratchet, with forward secrecy and break-in recovery.
- **Encryption:** ChaCha20-Poly1305 for every message.
- **Transport:** WebSocket Secure (WSS).
- **Authentication:** bcrypt passwords and optional TOTP 2FA.
- **Compliance:** audit logging, retention policies, and optional key escrow.

The server never sees plaintext or private keys. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the threat model and risk matrix, the security properties the system does and does not provide, and how its controls map to SOC 2, GDPR and HIPAA.

```
src/
  auth/        passwords (bcrypt), JWT access tokens, refresh rotation, TOTP 2FA
  crypto/      sodium init, HKDF/KDF chains, keys + safety numbers, X3DH, Double Ratchet, encrypted keystore
  server/      REST API (express), WebSocket relay (ws), validation, rate limiting, bootstrap
  storage/     SQLite (node:sqlite) schema, users, key bundles, ciphertext queue, tokens
  compliance/  hash-chained audit log, retention sweeper, key escrow (dual control)
  client/      reference ChatClient (Node) — all private-key operations happen here
tests/         54 tests: crypto unit tests + auth, E2E, escrow, TLS integration tests
docs/          THREAT_MODEL.md
scripts/       demo, dev server (with echo bot), interop peer, escrow key generation / offline opening
android/       native Android app (Kotlin + Compose), wire-compatible: see android/README.md
```

**Android:** a native Kotlin client lives in [`android/`](android/README.md). It uses the same libsodium primitives and is checked against this server and the JS client by live interop tests. Quick try: `npm run dev:server`, `adb reverse tcp:8443 tcp:8443`, install `android/app/build/outputs/apk/debug/app-debug.apk`, then sign in as `alice` / `alice-password-1` at `http://127.0.0.1:8443` and message `echobot`.

## Setup

You need **Node.js 22.13 or later**. The server uses the built-in `node:sqlite` module, so there is no native database driver. The code was tested on Node 26.

```bash
npm ci
npm test          # 54 tests (crypto, auth, end-to-end, escrow, real TLS/WSS)
npm run demo      # two users exchange E2E-encrypted messages; prints what the server sees
```

### Run the server

```bash
cp .env.example .env        # then fill in secrets (see below)

# Secrets
export JWT_SECRET=$(openssl rand -hex 32)
export TOTP_ENCRYPTION_KEY=$(openssl rand -hex 32)

# TLS. A self-signed certificate is fine for development; use a real CA certificate in production.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
export TLS_CERT_FILE=cert.pem TLS_KEY_FILE=key.pem

# The first admin. This is created only when the database is empty. Unset these variables after the first start.
export BOOTSTRAP_ADMIN_USERNAME=admin BOOTSTRAP_ADMIN_PASSWORD='change-me-immediately-123'

npm start                   # https://0.0.0.0:8443, wss://…/ws
```

The server **refuses to start without TLS** unless one of these is true:
- `TLS_TERMINATED_UPSTREAM=true` is set, because a TLS proxy such as nginx or an ALB sits in front;
- `ALLOW_INSECURE_TRANSPORT=true` is set, for development only. This setting is rejected when `NODE_ENV=production`.

In production, `ALLOWED_ORIGINS` is also required, because it is the defence against cross-site WebSocket hijacking.

### Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `PORT`, `HOST` | `8443`, `0.0.0.0` | Listen address |
| `DB_FILE` | `./data/chat.db` | SQLite path. Put it on an encrypted volume. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | — | Enable HTTPS and WSS (TLS ≥ 1.2) |
| `TLS_TERMINATED_UPSTREAM` | `false` | Plain HTTP behind a TLS proxy (sets `trust proxy`) |
| `ALLOW_INSECURE_TRANSPORT` | `false` | Development only; forbidden in production |
| `ALLOWED_ORIGINS` | — | Comma-separated Origin allowlist for WebSockets |
| `JWT_SECRET` | **required** | At least 32 bytes. HS256 signing key. |
| `JWT_SECRET_PREVIOUS` | — | Used to verify tokens during secret rotation |
| `ACCESS_TOKEN_TTL_SEC` | `900` | Access token lifetime; must be ≤ 900 |
| `REFRESH_TOKEN_TTL_SEC` | `604800` | Session lifetime (7 days) |
| `BCRYPT_COST` | `12` | Must be ≥ 12 |
| `TOTP_ENCRYPTION_KEY` | **required** | 64 hex characters. Encrypts TOTP secrets at rest. |
| `TOTP_ISSUER` | `EntChat` | Label shown in authenticator apps |
| `ALLOW_SELF_REGISTRATION` | `false` | `POST /auth/register`. Admin provisioning is the default. |
| `MAX_FAILED_LOGINS` | `5` | Failed logins allowed before the exponential lockout starts |
| `MESSAGE_RETENTION_DAYS` | `30` | Undelivered ciphertext is deleted after this many days (for example 30, 60 or 90) |
| `AUDIT_RETENTION_DAYS` | `365` | Audit log retention |
| `ESCROW_MODE` | `none` | `none`, `identity` or `journal` (see below) |
| `ESCROW_PUBLIC_KEY` | — | Required when escrow is enabled. The private key is kept **offline**. |
| `ESCROW_APPROVALS` | `2` | Number of distinct admins needed to release escrow; must be ≥ 2 |
| `JOURNAL_RETENTION_DAYS` | `2555` | Retention of the journal in `journal` mode |
| `RETENTION_SWEEP_MS` | `3600000` | How often the retention sweep runs |
| `WS_MAX_PAYLOAD`, `WS_MAX_CONN_PER_USER`, `WS_MAX_CONN`, `WS_MSG_RATE` | 64 KB, 5, 10000, 20/s | WebSocket abuse limits |
| `BUNDLE_FETCH_PER_HOUR` | `60` | Bundle fetches allowed per requester, to defend against OPK exhaustion |
| `REPLAY_WINDOW_SEC` | `300` | Freshness window for message timestamps |

## Using the client library

```js
const sodium = require('./src/crypto/sodium');
const { EncryptedKeyStore } = require('./src/crypto/keystore');
const { ChatClient } = require('./src/client/ChatClient');

await sodium.ready();
const keystore = await EncryptedKeyStore.open('./alice.keystore', 'alice-device-password'); // Argon2id
const alice = new ChatClient({ baseUrl: 'https://chat.example.com', keystore });
await alice.login('alice', 'password', /* totp code if 2FA enabled */);
await alice.setupKeys();      // first run: IK + SPK + 100 OPKs, publish public halves
await alice.connect();        // WSS; queued messages are delivered and acknowledged
await alice.maintainKeys();   // call daily: SPK rotation and OPK top-up

alice.on('message', (m) => console.log(m.from, m.body));
alice.on('receipt', (r) => console.log('delivered', r.id));
alice.on('identity_changed', ({ peerId }) => { /* block and ask the user to re-verify */ });
await alice.send(bobUserId, 'hello');
console.log(alice.safetyNumber(bobUserId)); // compare out of band, then alice.markVerified(bobUserId)
```

### HTTP API

| Method and path | Auth | Purpose |
|---|---|---|
| `POST /auth/register` | – | Self-registration; only works if enabled |
| `POST /auth/login` | – | Returns tokens, or `{mfaRequired, mfaToken}` when 2FA is on |
| `POST /auth/login/totp` | – | `{mfaToken, code}` exchanged for tokens |
| `POST /auth/refresh` | – | Rotates the refresh token; reuse of an old token revokes the session |
| `POST /auth/logout` | user | Revokes the jti and the session, and closes open sockets |
| `POST /auth/2fa/setup` / `enable` / `disable` | user | TOTP enrolment (QR data URL and otpauth URI) |
| `GET /users` | user | Directory of active users |
| `GET /config/escrow` | user | Escrow mode and the escrow public key |
| `PUT /keys/bundle` | user | Upload IK, SPK and OPKs. Replacing the IK needs `password`. |
| `POST /keys/signed-prekey` | user | SPK rotation |
| `POST /keys/one-time-prekeys` | user | OPK replenishment |
| `GET /keys/status` | user | Your own OPK count and the age of your SPK |
| `GET /keys/bundle/:userId` | user | Fetch a bundle; consumes one OPK. Rate-limited. Returns 410 if the user is deactivated. |
| `POST /admin/users` | admin | Provision a user |
| `POST /admin/users/:id/deactivate` · `reactivate` | admin | Deactivation kills sessions and blocks new X3DH sessions |
| `GET /admin/audit` · `GET /admin/audit/verify` | admin | Query the audit log (the read is itself audited) and verify the hash chain |
| `POST /admin/retention/run` | admin | Run the retention sweep now |
| `POST /admin/escrow/requests` · `/:id/approve` · `/:id/release` | admin | Escrow workflow under dual control |

The WebSocket protocol is documented at the top of [`src/server/wsServer.js`](src/server/wsServer.js).

## Key rotation procedures

| Key | Who | Frequency | Procedure |
|---|---|---|---|
| **Signed prekey (SPK)** | Client, automatic | Every 7 days | `maintainKeys()` generates a new SPK, signs it with the IK, and uploads it. The server keeps the 2 newest SPKs. The client keeps old SPK private keys for 30 days after they are superseded, so delayed initial messages can still be decrypted, and then deletes them. |
| **One-time prekeys (OPK)** | Client, automatic | When fewer than 10 remain | The server pushes `prekeys_low`, and the client tops up to 100. Each OPK private key is deleted as soon as it has been used once. |
| **Ratchet keys** | Protocol | Every message, and every reply | Handled automatically by the Double Ratchet. |
| **Identity key (IK)** | User | After a device loss or compromise | Run `setupKeys({ password })` on a fresh keystore. The server requires the password and logs `keys.identity.changed`. Peers receive `identity_changed` and must re-verify safety numbers (`trustIdentity`). Old sessions are dropped. |
| **`JWT_SECRET`** | Ops | Every 90 days, or immediately on suspected leak | 1. Set `JWT_SECRET_PREVIOUS` to the old value and `JWT_SECRET` to a new value, then restart. 2. After 15 minutes (the access token TTL), remove `JWT_SECRET_PREVIOUS`. Refresh tokens are opaque and are not affected. **If the secret has leaked**, skip the grace period and revoke every session: `UPDATE sessions SET revoked=1`. |
| **`TOTP_ENCRYPTION_KEY`** | Ops | Every year | Not automated. Decrypt each `totp_secret_enc` with the old key and re-encrypt it with the new key in a maintenance window. Alternatively, rotate by making users re-enrol (disable and set up 2FA again). |
| **TLS certificate** | Ops | Before it expires (ACME: 60–90 days) | Replace the files and restart, or let the TLS proxy handle it. |
| **Escrow keypair** | Custodians | Every year | 1. Run `scripts/escrow-keygen.js` offline. 2. Deploy the new `ESCROW_PUBLIC_KEY`. Clients re-deposit on their next `setupKeys` or SPK rotation. 3. Keep the old private key for as long as the retention period of data sealed under it, then destroy it, which crypto-shreds that data. |

## Compliance configuration

- **Audit logging.**
  - Every security event is written to a SHA-256 hash-chained `audit_log`: logins, failed logins, refresh-token reuse, message stored and delivered (metadata only), bundle fetches, identity changes, admin actions, and escrow actions.
  - Content fields are rejected in code.
  - Check integrity with `GET /admin/audit/verify`.
  - To forward entries to a SIEM or WORM store, pass `auditSink` into the config. It is an in-process hook.
- **Retention.**
  - `MESSAGE_RETENTION_DAYS` (for example 30, 60 or 90) deletes undelivered ciphertext. Delivered ciphertext is deleted as soon as it is acknowledged.
  - `AUDIT_RETENTION_DAYS` and `JOURNAL_RETENTION_DAYS` apply to the audit log and the journal.
  - The sweep runs every `RETENTION_SWEEP_MS`, or on demand through the admin API.
- **User provisioning.** Admins create and deactivate accounts. A deactivated account cannot log in, its tokens and open sockets are revoked immediately, and `GET /keys/bundle/:id` returns 410, so **no new sessions** can be established with it.
- **Key escrow.** It is off by default. Read THREAT_MODEL §7.1 first.
  - `ESCROW_MODE=identity`: clients seal the IK and each SPK to the escrow public key. This allows impersonation and MITM of *future* sessions. It does **not** give access to established conversations.
  - `ESCROW_MODE=journal`: in addition, every outgoing plaintext is sealed to the escrow key and kept for `JOURNAL_RETENTION_DAYS`. This is the only mode that allows producing message content on legal demand, and **it removes forward secrecy for the escrow key holder**.
  - Release workflow:
    1. An admin requests a release and states the legal reason.
    2. A *different* admin approves it.
    3. The sealed bundle is released.
    4. The custodians open it offline: `node scripts/escrow-open.js <priv> <pub> release.json`.

## Cryptographic design (summary)

| Purpose | Primitive | Why |
|---|---|---|
| Identity key | Ed25519 (`crypto_sign`), converted to X25519 for DH | One key can both sign SPKs and take part in X3DH. libsodium supports this conversion; XEdDSA is not available in libsodium. |
| DH | X25519 (`crypto_scalarmult`) | Constant-time, and rejects low-order points |
| X3DH and root KDF | HKDF-SHA-256 built on libsodium HMAC, tested against RFC 5869 vectors | Mixes new DH output into the key, as both Signal specifications require |
| Chain KDF | `crypto_kdf_derive_from_key` (BLAKE2b) | A PRF chain with domain-separated subkeys for the message key and the next chain key |
| Message AEAD | `crypto_aead_chacha20poly1305_ietf`, nonce derived from the message key | Constant-time in software. Nonce reuse is impossible by construction. |
| Keystore | Argon2id (`crypto_pwhash`) + XChaCha20-Poly1305 | Memory-hard password KDF, and nonces that are safe to pick at random |
| Escrow | `crypto_box_seal` | The server can store sealed data but cannot open it |
| TOTP secrets at rest | `crypto_secretbox` | The database alone does not give an attacker usable second factors |

Every cryptographic choice is explained in comments in `src/crypto/*`.

## Known limitations

- **No independent security audit.** Get a third-party crypto and application audit before you handle regulated data.
- **Single device per account.** One keystore per user. Multi-device would need per-device identities and fan-out, as in Sesame.
- **First-contact MITM.** Identity keys use trust-on-first-use plus manual safety numbers. There is no key transparency log.
- **Metadata is visible to the server:**
  - sender, recipient and timing;
  - the ratchet header, which is not encrypted;
  - presence, which is broadcast to the whole organisation.

  Ciphertext length is padded to 256-byte buckets. There is no sealed sender.
- **Single-instance deployment.**
  - SQLite, in-process rate limits, and in-memory socket routing.
  - Scaling out needs PostgreSQL, Redis for limits, presence and pub/sub, and sticky or brokered WebSocket routing.
  - There is no backup or DR tooling.
- **2FA is optional.** Enforce it by policy. WebAuthn is not implemented.
- **JavaScript memory hygiene.** `memzero` wipes the buffers we control, but the JS runtime may keep copies of secrets.
- **No browser UI.** There is a Node client and an Android app (`android/`), but no browser UI. A browser client must add its own XSS protections: strict CSP, no inline scripts, and refresh tokens in `HttpOnly` cookies.
- **Escrow deposits cannot be verified** by the server. A malicious client can deposit a sealed blob that does not contain its key.
- **Undelivered messages that expire** under the retention policy are deleted silently. The sender gets no "expired" receipt.
- **Hard deletion of users and GDPR data export are not implemented.** Deactivation is.

---

© 2026 Rafaiel Basem. All rights reserved. EntChat™ is a trademark of Rafaiel Basem. This code is published for viewing only. See [LICENSE](LICENSE).
