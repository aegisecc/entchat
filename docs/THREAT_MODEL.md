# EntChat Threat Model

| | |
|---|---|
| **System** | EntChat: an end-to-end encrypted enterprise chat (Node.js, `ws`, libsodium, X3DH + Double Ratchet) |
| **Version covered** | 1.0.0 (this repository) |
| **Method** | STRIDE per element and per trust boundary, with risk = Likelihood (1–5) × Impact (1–5) |
| **Status** | Living document. Review it when a release changes crypto, auth, storage or compliance features, and at least once a year. |

---

## 1. Scoring method

| Score | Likelihood | Impact |
|---|---|---|
| 1 | Needs a nation-state capability or an implausible chain of events | Negligible. No data exposure and no service effect. |
| 2 | Needs significant skill plus a specific precondition | Minor. Limited metadata exposure, or a short degradation for a few users. |
| 3 | Practical for a motivated attacker who has some access | Moderate. Metadata exposure, or one user's service lost for hours. |
| 4 | Common attack with public tooling. Expected to be tried. | Major. One user's message content or account is compromised. |
| 5 | Expected to happen. Opportunistic or automated. | Severe. Message content is exposed at scale, or trust in the whole system is broken. |

**Risk score = L × I.** The bands are: **Critical** 20–25, **High** 12–19, **Medium** 6–11, **Low** 1–5.

Each threat has two scores:
- **Inherent risk** is the risk with no controls in place.
- **Residual risk** is the risk with the controls in this repository, deployed as the README describes.

---

## 2. System overview

```
 ┌──────────── Client device (trusted by its user) ─────────────┐
 │ ChatClient                                                   │
 │  ├─ EncryptedKeyStore (Argon2id + XChaCha20-Poly1305)        │
 │  │    IK (Ed25519), SPK/OPK privates, ratchet sessions,      │
 │  │    pinned peer identity keys (TOFU), seen-message ids     │
 │  ├─ X3DH / Double Ratchet (libsodium)                        │
 │  └─ access JWT (memory), refresh token (memory)              │
 └───────────────▲──────────────────────────────▲───────────────┘
      TB1: Internet / TLS 1.2+ (HTTPS + WSS)    │
 ┌───────────────▼──────────────────────────────▼───────────────┐
 │ EntChat server (untrusted for content)                       │
 │  REST: /auth /keys /users /admin      WS: /ws relay          │
 │  Rate limiting, JWT verify + revocation, input validation    │
 │  Audit log (hash-chained), retention sweeper, escrow broker  │
 └───────────────▲───────────────────────────────▲──────────────┘
      TB2: process ↔ storage               TB3: admin ↔ server
 ┌───────────────▼─────────────┐   ┌─────────────▼──────────────┐
 │ SQLite (encrypted volume)   │   │ Admin (role=admin JWT)     │
 │ users, sessions, bundles,   │   │ provisioning, audit, escrow│
 │ ciphertext queue, audit,    │   │ (dual control)             │
 │ escrow blobs, journal       │   └────────────────────────────┘
 └─────────────────────────────┘
      TB4: escrow private key, OFFLINE (HSM / split custody)
```

**Message flow.**
1. The client logs in and gets a JWT.
2. The client opens WSS and sends `{type:auth}`.
3. The client fetches the peer's bundle, which consumes one OPK.
4. The client runs X3DH, then the Double Ratchet.
5. The client sends `{header, ciphertext[, x3dh]}`.
6. The server stores the envelope and relays it.
7. The recipient decrypts, saves its ratchet state, and sends an `ack`.
8. The server deletes the ciphertext and sends a delivery receipt to the sender.

---

## 3. Scope and assets

| ID | Asset | Location | Sensitivity | Security goal |
|---|---|---|---|---|
| A1 | **Client devices**: identity private key, SPK/OPK privates, ratchet state, decrypted history | Client keystore and process memory | **Critical** | C, I |
| A2 | **Server infrastructure**: process, host, TLS private key, `JWT_SECRET`, `TOTP_ENCRYPTION_KEY` | Server | High | C, I, A |
| A3 | **Key bundles**: IK, SPK and signature, OPKs (public) | SQLite | Medium for confidentiality, **critical for integrity** | I, A |
| A4 | **Session tokens**: access JWTs, refresh tokens, MFA challenge tokens | Client memory, and server as hashes | High | C, I |
| A5 | **Ciphertext store**: queued envelopes, receipts, compliance journal | SQLite | Medium. Content is sealed, but the metadata is sensitive. | C, I, A |
| A6 | **Audit logs**: who talked to whom and when, admin actions | SQLite plus an optional SIEM sink | High, because this is metadata | I, C |
| A7 | **Credentials**: bcrypt hashes, encrypted TOTP secrets | SQLite | High | C |
| A8 | **Escrow material**: sealed IK/SPK privates and the sealed journal | SQLite, plus the offline escrow private key | **Critical** | C |

**Trust boundaries**

| ID | Boundary | What crosses it | Primary controls |
|---|---|---|---|
| TB1 | Client ↔ Server | Credentials, tokens, public keys, ciphertext, presence, typing | TLS ≥ 1.2 with HSTS, E2EE, JWT checks, rate limits, strict validation |
| TB2 | Server ↔ Database | Every persisted record | Only non-secret content is stored; refresh tokens are stored hashed; TOTP secrets are encrypted; `secure_delete`; an encrypted volume |
| TB3 | Admin ↔ Server | Provisioning, audit reads, escrow workflow | `role=admin` taken from the database (not the token), audited reads, dual-control escrow |
| TB4 | Server ↔ Escrow key custodian | Released sealed blobs | Private key held offline; a release needs approvals from 2 or more distinct admins |

**Adversaries considered.**
- A passive network observer.
- An active network attacker.
- An honest-but-curious server operator.
- A malicious server, or an attacker who has taken over the server.
- An external attacker who holds stolen credentials.
- Malware on a client device.
- A malicious insider with the admin role.
- A compromised npm dependency.
- An attacker with physical access to the server.

**Out of scope.**
- Compromise of the client operating system's kernel or hardware. Section T3 discusses its effects.
- Rubber-hose cryptanalysis, that is, coercing a user into giving up keys.
- Side channels inside libsodium itself.

---

## 4. Risk matrix

### 4.1 Summary table, in the prescribed priority order

| # | Threat | STRIDE | Inherent L | Inherent I | **Inherent** | Residual L | Residual I | **Residual** |
|---|---|---|:-:|:-:|:-:|:-:|:-:|:-:|
| T1 | Compromised server (honest-but-curious or malicious) | I, T, S | 4 | 5 | **20 Critical** | 2 | 4 | **8 Medium** |
| T2 | MITM on key bundle distribution | S, T | 3 | 5 | **15 High** | 2 | 5 | **10 Medium** |
| T3 | Client device compromise | I, E | 3 | 5 | **15 High** | 3 | 4 | **12 High** |
| T4 | Credential theft / account takeover | S | 4 | 4 | **16 High** | 2 | 4 | **8 Medium** |
| T5 | Session token hijacking | S, E | 3 | 4 | **12 High** | 2 | 3 | **6 Medium** |
| T6 | Replay attacks | T, S | 3 | 3 | **9 Medium** | 1 | 2 | **2 Low** |
| T7 | DoS on key infrastructure and WebSockets | D | 4 | 3 | **12 High** | 3 | 2 | **6 Medium** |
| T8 | Abuse of the skipped-message-key cache | D | 3 | 3 | **9 Medium** | 1 | 2 | **2 Low** |
| T9 | Metadata leakage and traffic analysis | I | 5 | 3 | **15 High** | 4 | 3 | **12 High** |
| T10 | Insider threat (privileged admin) | E, I, T, R | 3 | 4 | **12 High** | 2 | 4 | **8 Medium** |
| T11 | Cryptographic implementation errors | I, T | 2 | 5 | **10 Medium** | 2 | 4 | **8 Medium** |
| T12 | Key escrow abuse (only when escrow is enabled) | I, E | 2 | 5 | **10 Medium** | 2 | 4 | **8 Medium** |
| T13 | Dependency supply-chain attack | T, I, E | 2 | 5 | **10 Medium** | 2 | 5 | **10 Medium** |
| T14 | Physical access to the server, including cold boot | I | 1 | 3 | **3 Low** | 1 | 2 | **2 Low** |

> **Reading the results.** End-to-end encryption moves the highest-risk item, T1, from Critical to Medium.
> Two risks stay **High** after mitigation:
> - **T3, client device compromise.** End-to-end encryption cannot protect an endpoint that is already compromised.
> - **T9, metadata leakage.** This design does not attempt to hide metadata, and enterprise audit logging requires keeping it.
>
> T2 and T13 keep a high impact. They need organisational controls, namely safety-number verification and dependency hygiene.

### 4.2 Residual heat map

```
Impact →      1        2          3          4               5
L=5 │                                                                 │
L=4 │                         T9                                      │
L=3 │                T7                 T3                            │
L=2 │                         T5        T1 T4 T10 T11 T12   T2 T13    │
L=1 │                T6 T8 T14                                        │
```

---

## 5. Threat details

Each threat below follows the same layout: Description, Attack vector, L × I, Mitigations, then Residual risk.
In the mitigations, ✅ means implemented in this repository, 🔧 means a deployment or operational control, and ➕ means a recommended future control.

### T1 Compromised server (honest-but-curious or malicious). Inherent 20, residual 8.

**Description.** An operator, or an attacker who controls the server process, reads stored data or changes the server's behaviour.

**Attack vector.** The attacker could:
- read the `messages`, `one_time_prekeys`, `audit_log` and journal tables;
- change the relay logic to drop, reorder, duplicate or forge frames;
- serve modified key bundles (this overlaps with T2);
- re-attribute a message to a different sender.

**Likelihood 4 × Impact 5.** A server is a high-value target, and content for the whole organisation sits behind it.

**Mitigations**
- ✅ **End-to-end encryption.** The server only ever handles public keys and AEAD ciphertext. Private keys never leave the device (`src/client/ChatClient.js`, `src/crypto/keystore.js`). Tests assert that no plaintext appears in the database or in the audit log (`tests/e2e.test.js`).
- ✅ **Signed prekeys are verified on the client** before X3DH (`x3dh.initiate`). The server also checks them on upload, as defence in depth.
- ✅ **Sender and recipient are bound inside the ciphertext.** The `{from,to}` fields are checked against the routing metadata, so the server cannot re-attribute a message.
- ✅ **AEAD with associated data** (AD = IK_A ‖ IK_B ‖ header). Any change to the header or ciphertext is rejected.
- ✅ **Transactional ratchet decrypt.** A forged frame cannot corrupt a session.
- ✅ **Replays and duplicates are rejected cryptographically.** Message keys are deleted after use.
- ✅ **Ciphertext is deleted as soon as the recipient acknowledges it**, and the retention sweep removes anything left over.
- 🔧 Host hardening, least-privilege service accounts, and an encrypted database volume.

**Residual risk (8).** A malicious server can still:
- (a) substitute identity keys for a peer's *first* contact, which is caught only if the users compare safety numbers (see T2);
- (b) see all metadata (see T9);
- (c) withhold or delay messages, which is a denial of service;
- (d) if journal escrow is enabled, hold sealed copies of messages (see T12).

Message content stays confidential.

---

### T2 MITM on key bundle distribution. Inherent 15, residual 10.

**Description.** An attacker substitutes their own public keys during X3DH, so the victim encrypts to the attacker. The attacker then relays and re-encrypts to the real peer.

**Attack vector.** One of the following:
- the server is malicious;
- an attacker breaks TLS between the client and the server;
- an attacker with a stolen account uploads a new identity key.

**Likelihood 3 × Impact 5.** A successful MITM silently exposes every message in the affected sessions.

**Mitigations**
- ✅ **SPK signature verification** on the client. The SPK key id is part of the signed message, so the signature also covers the id. An attacker cannot swap an SPK under a genuine IK (`tests/x3dh.test.js`).
- ✅ **Trust on first use (TOFU) pinning.** The client pins each peer's identity key and **refuses to encrypt** to a changed key until the user explicitly re-trusts it (`IdentityChangedError`, `trustIdentity`). Tested in "server key substitution … detected by TOFU pinning".
- ✅ **Safety numbers.** Each user's half is 5200 iterations of BLAKE2b, and the full number is 60 digits (`keys.safetyNumber`). Users compare it out of band and can then call `markVerified`.
- ✅ **Identity-key replacement needs password step-up**, and it is audit-logged as `keys.identity.changed`. Peers who are online get an `identity_changed` push.
- ✅ **TLS 1.2 or later** (1.3 is negotiated in the tests), with HSTS. Plain HTTP is refused unless explicitly allowed, and that override is forbidden in production.

**Residual risk (10).** TOFU cannot protect the *first* contact. A malicious server can MITM a pair of users who have never talked and who never compare safety numbers.
- ➕ Add **key transparency**: an auditable, append-only log of identity keys, as in CONIKS or WhatsApp's Auditable Key Directory.
- ➕ Make safety-number verification mandatory for high-sensitivity groups.
- ➕ Pre-provision identity keys with an enterprise directory signature, for example using the corporate PKI.

---

### T3 Client device compromise. Inherent 15, residual 12.

**Description.** Malware, a stolen unlocked device, or a forensic image gives an attacker the keystore, live memory, or the decrypted messages.

**Attack vector.**
- Infostealer malware.
- A malicious browser extension or Electron app.
- A device lost without a disk lock.
- Physical access combined with a weak keystore password.

**Likelihood 3 × Impact 5.**

**Mitigations**
- ✅ **The keystore is encrypted at rest** with Argon2id (64 MiB, t=3) and XChaCha20-Poly1305. The parameters are authenticated, so they cannot be silently downgraded. Wrong passwords and tampering fail closed. Writes are atomic, so a crash cannot tear the file.
- ✅ **Forward secrecy.** Message keys and chain keys are wiped after use (`sodium.memzero`). A stolen *current* state cannot decrypt earlier traffic (tested).
- ✅ **Break-in recovery.** After one Double Ratchet round trip with fresh DH keys, an attacker who only copied the state is locked out (tested in "break-in recovery").
- ✅ **Bounded lifetime for skipped keys** (7 days, at most 1000 entries). Superseded SPK private keys are deleted after their retention period.
- ✅ **One-time prekeys are deleted** right after their first use.
- 🔧 Require MDM-managed devices with disk encryption and screen lock, and EDR on endpoints.

**Residual risk (12).** End-to-end encryption **cannot protect a compromised endpoint**:
- malware with ongoing access reads plaintext as the user does;
- a keylogger captures the keystore password;
- JavaScript cannot guarantee that memory is wiped, because the garbage collector may leave copies behind;
- this reference client keeps no plaintext history, but apps built on it will.

➕ Planned improvements:
- Wrap the keystore key with a hardware keystore: TPM, Secure Enclave, or Android Keystore.
- Add an idle auto-lock (`ks.lock()`).
- Support remote wipe through MDM.

---

### T4 Credential theft / account takeover. Inherent 16, residual 8.

**Description.** An attacker gets a user's password through phishing, credential stuffing, or brute force, and signs in as that user.

**Attack vector.**
- Online guessing.
- Reused passwords leaked from other sites.
- A phishing page.
- An offline crack of a leaked hash database.

**Likelihood 4 × Impact 4.**

**Mitigations**
- ✅ **bcrypt** with cost 12 or more, enforced at startup. Each hash has its own salt. Passwords longer than 72 bytes are rejected, because bcrypt would silently truncate them.
- ✅ **Password policy**: at least 12 characters.
- ✅ **Lockout per account**: exponential lockout after `MAX_FAILED_LOGINS` failures, capped at 1 hour.
- ✅ **Rate limits per IP and per username**: 30 and 10 requests per minute.
- ✅ **No user enumeration**: the error message is the same in every case, and a dummy bcrypt comparison runs for unknown users.
- ✅ **TOTP 2FA** with a two-step MFA token and secrets encrypted at rest. A **code can't be replayed**, because `afterTimeStep` rejects any code at or before the last accepted time step.
- ✅ **Account takeover does not reveal message history.** Message keys live on the victim's device, not on the server. An attacker who re-keys the account triggers `identity_changed` warnings for every peer, and needs the password again to replace the identity key.
- ✅ **Self-registration is off by default.** Accounts are provisioned by an admin.

**Residual risk (8).** 2FA is *optional*, per the requirements. Phishing that relays TOTP codes in real time remains possible.
- ➕ Enforce 2FA for every account through policy.
- ➕ Add WebAuthn/FIDO2, which resists phishing.
- ➕ Check new passwords against a breached-password list such as HIBP k-anonymity.

---

### T5 Session token hijacking. Inherent 12, residual 6.

**Description.** An attacker steals an access token or refresh token and replays it.

**Attack vector.**
- XSS in a web client.
- Tokens written to logs or URLs.
- Network interception.
- Malware on the device.

**Likelihood 3 × Impact 4.**

**Mitigations**
- ✅ **Access JWTs live for 15 minutes**, enforced by config validation. They are signed with HS256, and verification **pins the algorithm list**, which blocks `alg:none` and algorithm confusion. Issuer and audience are checked too (tests cover forged and expired tokens).
- ✅ **Server-side revocation.**
  - Logout adds the token's `jti` to the revocation list and revokes the session.
  - Every request and **every WebSocket frame** checks the jti, the session, and that the account is active.
  - Logout and deactivation close the user's open sockets immediately.
- ✅ **Refresh tokens rotate and detect reuse.**
  - Refresh tokens are opaque 256-bit values and are stored only as SHA-256 hashes.
  - Each refresh token works once.
  - Presenting a used token **revokes the entire session**, logs `auth.refresh.reuse_detected`, and kills the access token tied to that session.
- ✅ **The WebSocket token goes in the first frame, not the URL**, so it never appears in proxy logs.
- ✅ **Origin allowlist** (`ALLOWED_ORIGINS`, required in production) blocks cross-site WebSocket hijacking.
- ✅ Responses use `Cache-Control: no-store` and a strict CSP.

**Residual risk (6).** A stolen access token can be used for at most 15 minutes, until the user logs out, or until reuse of the refresh token is detected. Note that using a token does **not** reveal message content.
- ➕ Bind tokens to the client: DPoP, or mTLS for managed devices.
- ➕ Browser clients should keep refresh tokens in `HttpOnly; Secure; SameSite=Strict` cookies.

---

### T6 Replay attacks. Inherent 9, residual 2.

**Description.** An attacker re-sends captured WebSocket frames, ciphertexts, X3DH initial messages, TOTP codes, or refresh tokens.

**Likelihood 3 × Impact 3.**

**Mitigations.** These are layered.
- ✅ **Transport layer.**
  - The pair (sender, client message id) is unique; duplicates are rejected with `error: replay`.
  - The client timestamp must fall within ±`REPLAY_WINDOW_SEC` (300 s); older frames are rejected with `stale`.
  - The dedupe table is kept for longer than the window.
- ✅ **Crypto layer.** Each message key is used once and then deleted, so a re-injected envelope fails to authenticate. The client also deduplicates server message ids, so a lost acknowledgement does not show a message twice (tested).
- ✅ **X3DH.** One-time prekeys are claimed atomically on the server (a single `DELETE … RETURNING`) and deleted on the client after first use. Replaying an initial message that used an OPK fails.
- ✅ **Auth.** TOTP enforces `afterTimeStep`. MFA challenge tokens work once (their jti is revoked when used). Refresh tokens rotate and detect reuse.

**Residual risk (2).** An initial message that carried **no OPK**, because the recipient's OPKs had run out, can be replayed to a recipient who has *lost* their session state. That recipient would build a new session and could show the message again. This limitation is documented in X3DH §4.2.
- ➕ Notify users when their OPKs run out.
- ➕ Have the client remember X3DH ephemeral keys it has already seen for the SPK's lifetime.

---

### T7 Denial of service on key infrastructure. Inherent 12, residual 6.

**Description.** An attacker exhausts a victim's one-time prekeys, floods WebSocket connections or frames, or uploads very large payloads.

**Likelihood 4 × Impact 3.**

**Mitigations**
- ✅ **Bundle-fetch limits**: per requester (`BUNDLE_FETCH_PER_HOUR`, default 60) and per (requester, target) pair (10 per hour).
- ✅ **OPK replenishment.** The server sends `prekeys_low` when fewer than 10 OPKs remain, and the client tops up to 100.
- ✅ **X3DH still works without an OPK**, with slightly weaker properties (T6). Running out of OPKs degrades security a little but does not stop messaging (tested).
- ✅ **WebSocket limits.**
  - Payloads are capped at 64 KB.
  - Each connection has a token bucket (20 messages/s, burst 40) and is closed with 4429 if it exceeds it.
  - At most 5 sockets per user and a global connection cap.
  - Clients must authenticate within 5 s.
  - A heartbeat reaps dead sockets.
  - `perMessageDeflate` is turned off, which blocks compression bombs.
- ✅ **Request limits.** JSON bodies are capped at 64 KB, and HTTP header and request timeouts are set.
- ✅ **Upload caps.** At most 200 OPKs per upload and 500 stored per user.
- 🔧 Put the server behind a reverse proxy or WAF with L4/L7 DDoS protection.

**Residual risk (6).** The rate limiters run in process, so each instance in a horizontally scaled deployment enforces its own limits.
- ➕ Move the limiter state to Redis.
- ➕ Throttle by IP at the edge.

---

### T8 Abuse of the skipped-message-key cache. Inherent 9, residual 2.

**Description.** A malicious peer or server sends headers with huge message counters (`n` or `pn`). This forces the recipient to derive and store large numbers of skipped keys, which exhausts CPU, memory, and storage.

**Likelihood 3 × Impact 3.**

**Mitigations**
- ✅ **`MAX_SKIP = 1000`.** The client refuses to skip more than this many keys in one step, and it checks **before** deriving any key (tested).
- ✅ **`MAX_SKIPPED_CACHE = 1000` per session**, with FIFO eviction (tested: two chains of 900 skipped keys each still stay within the cap).
- ✅ **Skipped keys expire after 7 days.**
- ✅ **Decryption is transactional.** Skipping happens on a clone, so a forged message with no valid tag **cannot** fill the cache. Only messages that authenticate are committed (tested).
- ✅ **At most 5 sessions are kept per peer.**

**Residual risk (2).** A legitimate peer who turns malicious can still force evictions, which makes real out-of-order messages undecryptable. The effect is limited to that one conversation.

---

### T9 Metadata leakage. Inherent 15, residual 12.

**Description.** Even without plaintext, the server, the database, the audit log, and network observers learn who talks to whom, when, how often, roughly how much, who is online, who is typing, and when sessions are reset.

**Likelihood 5 × Impact 3.** The leakage is certain; the server sees it by design.

**Mitigations**
- ✅ **Plaintext is padded** to 256-byte buckets (ISO/IEC 7816-4), so exact message length is hidden (tested).
- ✅ **TLS** hides all metadata from passive observers on the network, apart from timing and volume.
- ✅ **Data minimisation.** The audit log has no content fields, and the code rejects detail keys such as `plaintext`, `body`, `ciphertext` or `token`. Ciphertext is deleted on acknowledgement, receipts on delivery, and the replay table after 24 hours.
- ✅ Retention limits apply to the audit log (`AUDIT_RETENTION_DAYS`).
- ✅ **Typing indicators** go only to the named recipient. Presence carries only a user id and an online flag.

**Residual risk (12). This is deliberate and largely unavoidable here.** Enterprise audit logging *requires* sender, recipient and timestamp metadata. In addition:
- the Double Ratchet header (ratchet public key and counters) is not encrypted;
- presence is broadcast to every connected user in the organisation;
- the server sees IP addresses.

➕ Possible improvements:
- Header encryption, as in Double Ratchet §4.
- Sealed sender, to hide the sender from the relay.
- Presence scoped to a contact list.
- Cover traffic.
- Pseudonymous identifiers in the audit log, with the identity mapping held by compliance.

---

### T10 Insider threat (privileged admin). Inherent 12, residual 8.

**Description.** An admin abuses the role to:
- read audit logs to profile employees;
- deactivate accounts;
- tamper with audit records;
- manipulate key bundles;
- try to get escrowed keys.

**Likelihood 3 × Impact 4.**

**Mitigations**
- ✅ **Admins cannot read content.** Content never reaches the server.
- ✅ **Audit reads are themselves audited** (`audit.read`, with the filter used).
- ✅ **The audit log is tamper-evident.** It is a SHA-256 hash chain; `GET /admin/audit/verify` detects edited, deleted or reordered rows (tested). An optional `auditSink` forwards entries to a WORM store or a SIEM.
- ✅ **Key-bundle manipulation is limited.** Admins have no API to write bundles. A bundle forged directly in the database must still carry a valid SPK signature (client-checked) and must survive TOFU on clients (see T2).
- ✅ **Escrow is under dual control.**
  - A request needs a documented reason of at least 10 characters.
  - The requester **cannot approve their own request**.
  - Release needs at least `ESCROW_APPROVALS` (minimum 2) distinct admins.
  - Every step is audit-logged.
  - Even after release, the blobs are sealed to an **offline** key the server never holds.
- ✅ **Role checks use the database**, not the role claim in the JWT, so demoting an admin takes effect immediately.

**Residual risk (8).** An admin who has direct shell access to the database can still:
- read metadata directly;
- rewrite the *entire* hash chain consistently.

🔧 Planned and operational controls:
- Anchor the chain head externally on a schedule (WORM, or a timestamping service).
- Ship audit events to a SIEM the admin cannot write to.
- Separate the duties of chat admins and infrastructure admins.
- Use just-in-time privileged access.

---

### T11 Cryptographic implementation errors. Inherent 10, residual 8.

**Description.** libsodium is misused (nonce reuse, a missed signature check, KDF domain collisions, non-constant-time comparisons, accepting low-order points), or the protocol state machine has a bug.

**Likelihood 2 × Impact 5.**

**Mitigations**
- ✅ **Nonce reuse is structurally impossible in the ratchet.**
  - Each message key encrypts exactly one message, and the AEAD nonce is *derived* from it with HKDF, so there is no RNG dependency.
  - The keystore uses XChaCha20 with 192-bit random nonces.
- ✅ **HKDF is tested against RFC 5869** test cases 1 and 3.
- ✅ **Domain separation** across every KDF, signature and AD:
  - `EntChat-X3DH-v1`, `EntChat-DoubleRatchet-Root-v1`, `EChatCK1`, `EntChat-MessageKey-v1`, `EntChat-SignedPreKey-v1:`, `EntChat-AD-v1`, `EntChat-Fingerprint-v1`;
  - X3DH also uses the 0xFF×32 prefix F.
- ✅ **Low-order points are rejected.** `crypto_scalarmult` refuses all-zero outputs, and the code double-checks (tested).
- ✅ **Constant-time comparisons** with `sodium.memcmp`, and `memzero` on secrets.
- ✅ **Signature checks use libsodium's own Ed25519** verification (`crypto_sign_verify_detached`).
- ✅ **The protocol follows the Signal specifications.** 27 crypto unit tests cover:
  - agreement;
  - forward secrecy;
  - break-in recovery;
  - out-of-order delivery;
  - tampering;
  - the skip limits;
  - serialisation.
- ✅ **Fails closed.** Every decryption and verification failure raises an error. Nothing falls back to plaintext.

**Residual risk (8).**
- **This implementation has not been independently audited.**
- Using one Ed25519 key for both signing and DH, through birational conversion, is common but less studied than XEdDSA.
- JavaScript cannot guarantee that secrets are zeroised in memory.

➕ Recommended:
- A third-party cryptographic audit before production use with regulated data.
- Differential tests against libsignal test vectors.
- Fuzzing of `decodeHeader` and of the envelope validation.

---

### T12 Key escrow abuse (compliance mode only). Inherent 10, residual 8.

**Description.** Someone gets unauthorised access to escrowed identity or SPK private keys, or to the sealed message journal. With those they can impersonate users, MITM future sessions, or read journaled history.

**Likelihood 2 × Impact 5.** This threat applies only when `ESCROW_MODE ≠ none`, which is off by default.

**Mitigations**
- ✅ **Clients seal escrow data on the device** with `crypto_box_seal` to the organisation's escrow public key. The **private key never touches the server** (`scripts/escrow-keygen.js` is meant to be run offline).
- ✅ **Dual-control release with audit logging** (see T10). A request can be released only once.
- ✅ **Journal retention is bounded** by `JOURNAL_RETENTION_DAYS`.
- 🔧 Split the escrow private key with Shamir secret sharing (k-of-n) on HSMs or smartcards held by different custodians, such as legal, security and the DPO.

**Residual risk (8).** Anyone who holds the escrow private key **and** the database can read every journaled message, with no forward secrecy. Section 7 describes the trade-off.
- The server cannot check that a sealed blob really contains the user's key. A malicious client could deposit garbage.
- ➕ Add periodic escrow attestation: a test decryption by the custodians.

---

### T13 Dependency supply-chain attack. Inherent 10, residual 10.

**Description.** A malicious version of a dependency is published (`libsodium-wrappers-sumo`, `ws`, `bcrypt`, `jsonwebtoken`, `otplib`, `express`, or one of their transitive dependencies). It exfiltrates keys or weakens the cryptography.

**Likelihood 2 × Impact 5.** A compromised crypto library on clients breaks everything.

**Mitigations**
- ✅ **The direct dependency set is small**, 7 packages:
  - storage uses the built-in `node:sqlite` rather than a native ORM;
  - the test framework is the built-in `node:test`;
  - HKDF is implemented locally and tested against vectors.
- ✅ **`package-lock.json`** pins exact versions and integrity hashes.
- ✅ **Install scripts are surfaced**: npm 11 warns about packages with install scripts that are not allowlisted. Only `bcrypt` has one, and it loads a prebuilt binary through `node-gyp-build`.
- 🔧 Install with `npm ci --ignore-scripts` plus an explicit allowlist, and run `npm audit signatures` in CI.
- 🔧 Use Socket, Snyk or Dependabot, and review every upgrade of a crypto dependency by hand.

**Residual risk (10).** The impact cannot be lowered. A trusted crypto library that has been compromised defeats end-to-end encryption.
- ➕ Vendor libsodium and check it against the upstream release signatures.
- ➕ Use reproducible client builds.
- ➕ Apply SRI and a strict CSP to web clients.

---

### T14 Physical access to the server, including cold boot. Inherent 3, residual 2.

**Description.** An attacker with physical access images the disk or the RAM.

**Likelihood 1 × Impact 3.** Message keys do not exist on the server, so the worst case is the exposure of server secrets and metadata.

**Mitigations**
- ✅ **No message keys or private keys live on the server.** The escrow private key is offline.
- ✅ **Little usable material at rest.** Refresh tokens are hashed, TOTP secrets are encrypted, and SQLite runs with `secure_delete=ON`.
- 🔧 Use full-disk encryption, a cloud provider with physical controls, and confidential computing (SEV-SNP or TDX) for memory encryption.
- 🔧 Keep `JWT_SECRET` and `TOTP_ENCRYPTION_KEY` in a KMS or secrets manager, not in `.env` files.

**Residual risk (2).** A memory dump would expose `JWT_SECRET`, which allows forging tokens until the secret is rotated (see the README), along with `TOTP_ENCRYPTION_KEY` and metadata. It would not expose message content.

---

## 6. Security properties

| Property | Achieved? | Formal statement and conditions |
|---|:-:|---|
| **Confidentiality against a passive adversary** | ✅ Yes | A network adversary who sees every TLS record learns nothing about message plaintext beyond its padded length class and timing. TLS protects the transport, and IND-CCA2 ChaCha20-Poly1305 with keys from X3DH and the Double Ratchet protects the content. This holds under the Gap-DH assumption on X25519 and with HKDF and BLAKE2b treated as PRFs. |
| **Confidentiality against a compromised server** | ✅ Yes, conditional | A server that controls storage and relay learns no plaintext for any session whose identity keys are authentic. That holds if (i) the pinned key is genuine, either verified by safety number or not substituted at first contact, and (ii) escrow mode ≠ `journal`. If (i) fails, an active server can MITM the session (T2). |
| **Forward secrecy** | ✅ Yes, with bounds | If either party's full state is compromised at time t, messages whose keys were deleted before t stay confidential. The bounds: (a) skipped keys are kept for up to 7 days or 1000 entries; (b) an SPK private key is kept for up to about 37 days, so initial messages that used *no OPK* could be decrypted while it is retained; (c) identity escrow lets the escrow holder decrypt no-OPK initial messages; (d) journal escrow removes forward secrecy for the escrow holder. |
| **Break-in recovery (post-compromise security)** | ✅ Yes, against a passive adversary | After a one-time state compromise, once each party has completed a DH ratchet step with a key pair generated *after* the compromise, the adversary cannot derive new message keys (tested). This does not apply if the adversary keeps active access to the device, or actively MITMs the next ratchet keys while holding the stolen state. |
| **Authentication of key bundles** | ⚠ Partial | SPKs are cryptographically bound to the IK, through a signature over (prefix ‖ keyId ‖ SPK) that the client checks. IK-to-user binding relies on TOFU plus optional safety-number comparison. There is no key transparency or PKI anchoring, so a first contact that is never verified can be MITMed. |
| **Deniability** | ⚠ Partial, by design | **Cryptographic layer:** offline deniability as in Signal. Messages are authenticated with symmetric MACs that either party could forge, and X3DH transcripts can be simulated. The SPK signature does prove that a user *published* a prekey, but not that the user sent any message. **System layer: not deniable.** The server's audit log records sender, recipient and timestamp, chained by hash, and journal escrow stores the plaintext sealed. This is a deliberate trade-off: enterprise compliance (record-keeping, e-discovery) conflicts with deniability. |
| **Replay protection** | ✅ Yes | A frame or ciphertext replayed through any path is rejected by at least one layer: transport dedupe within the time window, per-message key deletion, the client's seen-id set, or OPK consumption. The exception is the no-OPK, lost-state edge case in T6. |
| **Metadata protection** | ⚠ Partial | **Hidden:** content, and exact length (256-byte buckets). **Hidden from network observers only:** all routing metadata, which TLS covers. **Visible to the server and admins:** sender, recipient, timestamps, size class, ratchet public keys and counters, presence, typing, IP addresses, and the X3DH header on initial messages. No sealed sender or header encryption is implemented. |

---

## 7. Compliance considerations

### 7.1 How key escrow breaks forward secrecy, and the compensating controls

The Double Ratchet gets forward secrecy by **deleting** keys, so that no party, including the endpoints themselves, can reconstruct past message keys. Escrow is the opposite: a deliberate, durable copy of key material held by a third party. The two escrow modes break different things.

| Mode | What is escrowed | What the escrow holder can do | Effect on forward secrecy and break-in recovery |
|---|---|---|---|
| `none` (default) | Nothing | Nothing | Full guarantees, as in §6 |
| `identity` | IK private key, and each SPK private key | (1) Impersonate the user, and MITM **future** sessions; (2) decrypt X3DH **initial** messages that did not use an OPK, while the SPK is escrowed; (3) **cannot** decrypt established ratchet traffic, because ratchet keys are ephemeral and never escrowed | Forward secrecy for ratchet traffic still holds. Break-in recovery is **void** for the escrow holder, who can always re-enter by MITM, since the identity is permanently "compromised" towards them. |
| `journal` | Everything in `identity`, plus every plaintext the sender's client seals to the escrow key | Read every journaled message, for the whole retention period | **Forward secrecy is eliminated** for the escrow holder. One compromise of the escrow key, together with the database, exposes all history within `JOURNAL_RETENTION_DAYS`. |

**Why "escrow the identity key" alone does not give lawful access to content.** In a Double Ratchet system, the identity key authenticates sessions; it does not decrypt them. Organisations that need to produce message content for e-discovery must use `journal` mode, and must accept the loss of forward secrecy. This document says so plainly so the trade-off is an informed decision.

**Compensating controls (implemented ✅ and operational 🔧)**
1. ✅ **The escrow private key is offline.** It is never on the server, so compromising the server alone yields only sealed blobs.
2. ✅ **Release needs dual control**, with a mandatory legal reason and no self-approval, and the whole process is audit-logged.
3. ✅ **Journal retention is bounded.** Each journal entry is deleted after `JOURNAL_RETENTION_DAYS`.
4. ✅ **Users can see the mode** through `GET /config/escrow`. 🔧 Show users a persistent banner, and tell them in the acceptable-use policy.
5. 🔧 Split custody of the escrow key, with Shamir k-of-n on HSMs. Rotate the escrow key every year (see the README). Destroying an old escrow key ends access to everything sealed under it, which is crypto-shredding.
6. 🔧 Have legal or compliance co-sign each release, outside the system, and send release events to the SIEM in real time.

### 7.2 Control mapping

#### SOC 2 Type II (Trust Services Criteria 2017, revised 2022)

| Criterion | Requirement (summary) | EntChat control |
|---|---|---|
| CC6.1 | Logical access security over protected information | E2EE; bcrypt; JWT plus server-side session checks; RBAC with the role read from the database |
| CC6.2 | Registration and authorisation of users | Admin provisioning API; self-registration off by default |
| CC6.3 | Removal of access | Deactivation revokes all sessions, closes sockets, and blocks new X3DH sessions (410) |
| CC6.6 | Protection against threats from outside the system boundary | TLS ≥ 1.2 with HSTS; rate limits; origin allowlist; input validation |
| CC6.7 | Restricted transmission of data | TLS plus end-to-end encryption; ciphertext only on the server |
| CC6.8 | Prevention of unauthorised software | Lockfile, blocked install scripts (🔧 CI signature checks) |
| CC7.2 | Monitoring for anomalies | Audit events: login failures, refresh-token reuse, identity-key changes, escrow actions (🔧 SIEM alerting) |
| CC7.3–7.4 | Incident evaluation and response | Hash-chain verification; session revocation (🔧 an IR runbook is still needed) |
| CC8.1 | Change management | 🔧 Organisational: PR review and the test suite (54 tests) as a gate |
| A1.2 | Availability, backups and recovery | **Gap**: one instance, SQLite (see §7.3) |
| C1.2 | Disposal of confidential information | Retention sweeper; deletion on ack; `secure_delete` |

#### GDPR Article 32 (security of processing)

| Art. 32 | Requirement | EntChat control |
|---|---|---|
| (1)(a) | Pseudonymisation and encryption | E2EE content; random UUID user ids in logs; encrypted TOTP secrets; hashed refresh tokens |
| (1)(b) | Ongoing confidentiality, integrity, availability and resilience | AEAD integrity; tamper-evident audit; rate limits (availability: **gap**, see §7.3) |
| (1)(c) | Restore availability and access after an incident | **Gap**: there is no backup or restore tooling. Note that ratchet state lives on clients by design. |
| (1)(d) | Regular testing and evaluation | Automated test suite; this threat model (🔧 pentest and crypto audit) |
| 32(2) | Account for the risks of processing | §4 risk matrix |
| Related Art. 5(1)(c), (e) | Data minimisation, storage limitation | Content-free audit log; deletion on ack; configurable retention |
| Related Art. 17 | Right to erasure | **Partial**: deactivation exists but hard deletion of a user does not; audit and journal retention may conflict (a legal-hold exception) |
| Related Art. 25 | Data protection by design | E2EE by default; escrow off by default |

#### HIPAA Security Rule §164.312 (technical safeguards)

| Standard | Spec. | EntChat control |
|---|---|---|
| (a)(1) Access control | | RBAC, JWT, session revocation, E2EE |
| | (a)(2)(i) Unique user identification (R) | UUID per user; unique usernames |
| | (a)(2)(ii) Emergency access procedure (R) | **Gap**: no break-glass procedure. Escrow could serve, but it is not designed for that. |
| | (a)(2)(iii) Automatic logoff (A) | 15-minute access tokens; sockets close when the token expires. **Gap**: no idle lock on the client UI or keystore. |
| | (a)(2)(iv) Encryption and decryption (A) | ChaCha20-Poly1305 E2EE; Argon2id-protected keystore |
| (b) Audit controls | | Hash-chained audit log of logins, message metadata, key and admin events |
| (c)(1) Integrity | (c)(2) Authenticate ePHI (A) | AEAD tags on every message; AD binds identities and the header; sender and recipient bound inside the ciphertext |
| (d) Person or entity authentication | | bcrypt passwords plus optional TOTP; safety numbers for peer authentication |
| (e)(1) Transmission security | (e)(2)(i) Integrity controls; (e)(2)(ii) Encryption (A) | TLS ≥ 1.2 (1.3 preferred) plus E2EE |

### 7.3 Gaps between this implementation and full compliance

| # | Gap | Affects | Recommendation |
|---|---|---|---|
| G1 | **Single instance, no HA, backups or DR** (SQLite, in-process rate limits) | SOC 2 A1.2, GDPR 32(1)(b)–(c) | Run PostgreSQL with replication, Redis for limits and presence, and several stateless relays behind a load balancer. Back up encrypted and test restores. |
| G2 | **2FA is optional** | SOC 2 CC6.1, HIPAA (d) | Enforce 2FA through policy; add WebAuthn |
| G3 | **No independent cryptographic audit** | All frameworks (due diligence) | Commission an audit before production use with regulated data |
| G4 | **No key transparency** (first-contact MITM) | GDPR 32(1)(b) | Add an auditable key directory, or sign identity keys with the enterprise PKI |
| G5 | **The hash chain is not externally anchored**, and the SIEM sink is only a hook | SOC 2 CC7.2, HIPAA (b) | Ship audit entries to WORM storage or a SIEM; anchor the head hash every hour |
| G6 | **No emergency (break-glass) access** | HIPAA (a)(2)(ii) | Define a procedure: either journal mode with an emergency release, or accept that content is unrecoverable by design |
| G7 | **No client idle lock, remote wipe or MDM integration** | HIPAA (a)(2)(iii), SOC 2 CC6.1 | Add keystore auto-lock and MDM attestation |
| G8 | **No hard deletion of users or GDPR export** | GDPR Art. 15, 17, 20 | Add an erasure workflow that respects legal holds |
| G9 | **Escrow deposits cannot be verified by the server** | Compliance evidence | Periodic custodian test-decrypt attestation |
| G10 | **No multi-device support** (one keystore per account) | Usability and availability | Per-device identities and fan-out (Sesame) |
| G11 | **Secrets in environment variables** | SOC 2 CC6.1 | Use a KMS or secrets manager; rotate on the schedule in the README |
| G12 | **No organisational artefacts**: BAA, DPIA, records of processing, IR plan, risk analysis | HIPAA §164.308, GDPR Art. 30/35 | Organisational work: software alone cannot make a deployment compliant |
