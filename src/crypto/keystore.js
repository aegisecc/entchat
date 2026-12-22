'use strict';
/**
 * Client-side encrypted key store (identity key, prekeys, ratchet sessions, trusted IKs).
 *
 *  - Key derivation: Argon2id (`crypto_pwhash`, ALG_ARGON2ID13). Argon2id is memory-hard,
 *    so offline guessing of the password against a stolen keystore costs memory as well
 *    as CPU (defeats GPU/ASIC farms far better than PBKDF2/bcrypt). Defaults: 64 MiB,
 *    3 passes — above OWASP's 2024 minimum (19 MiB, t=2). Parameters are stored in the
 *    file and authenticated, so they can be raised later and cannot be silently downgraded.
 *  - Encryption: `crypto_aead_xchacha20poly1305_ietf`. XChaCha's 192-bit nonce makes
 *    random nonces safe for an unbounded number of re-saves under the same key (unlike
 *    the 96-bit IETF nonce, where random nonces risk collision after ~2^32 writes).
 *  - The file header (version, salt, KDF params) is the AEAD associated data.
 *  - Writes are atomic (temp file + rename) so a crash never leaves a torn keystore,
 *    which would otherwise desynchronise ratchets.
 *
 * Note: this is a password-based store. On platforms with a hardware keystore (Secure
 * Enclave, TPM, Android Keystore) the storage key should be wrapped by it instead.
 */
const fs = require('node:fs');
const path = require('node:path');
const { get, b64, utf8, wipe } = require('./sodium');

const VERSION = 1;
const DEFAULT_KDF = { opslimit: 3, memlimit: 64 * 1024 * 1024 };

class KeystoreError extends Error {}

function deriveKey(password, salt, { opslimit, memlimit }) {
  const s = get();
  if (opslimit < s.crypto_pwhash_OPSLIMIT_INTERACTIVE || memlimit < s.crypto_pwhash_MEMLIMIT_INTERACTIVE) {
    throw new KeystoreError('Argon2id parameters below libsodium INTERACTIVE minimum');
  }
  return s.crypto_pwhash(32, password, salt, opslimit, memlimit, s.crypto_pwhash_ALG_ARGON2ID13);
}

const adFor = (h) => utf8(JSON.stringify({ v: h.v, salt: h.salt, kdf: h.kdf }));

class EncryptedKeyStore {
  /** @param {string|null} file  null => in-memory only (tests) */
  constructor(file, key, header, data) {
    this.file = file; this._key = key; this._header = header; this.data = data;
  }

  static async open(file, password, { kdf = DEFAULT_KDF } = {}) {
    const s = get();
    if (file && fs.existsSync(file)) {
      const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (raw.v !== VERSION) throw new KeystoreError(`unsupported keystore version ${raw.v}`);
      const header = { v: raw.v, salt: raw.salt, kdf: raw.kdf };
      const key = deriveKey(password, b64.dec(raw.salt), raw.kdf);
      let pt;
      try {
        pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, b64.dec(raw.ct), adFor(header), b64.dec(raw.nonce), key);
      } catch {
        wipe(key);
        throw new KeystoreError('wrong password or corrupted keystore');
      }
      const data = JSON.parse(new TextDecoder().decode(pt));
      wipe(pt);
      return new EncryptedKeyStore(file, key, header, data);
    }
    const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
    const header = { v: VERSION, salt: b64.enc(salt), kdf };
    const ks = new EncryptedKeyStore(file, deriveKey(password, salt, kdf), header, {});
    ks.save();
    return ks;
  }

  get(k) { return this.data[k]; }
  set(k, v) { this.data[k] = v; }
  delete(k) { delete this.data[k]; }

  /** Serialise and encrypt the whole store. Returns the encrypted blob (also written to disk if file-backed). */
  save() {
    if (!this._key) throw new KeystoreError('keystore is locked');
    const s = get();
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const pt = utf8(JSON.stringify(this.data));
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, adFor(this._header), null, nonce, this._key);
    wipe(pt);
    const blob = { ...this._header, nonce: b64.enc(nonce), ct: b64.enc(ct) };
    if (this.file) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(blob), { mode: 0o600 });
      fs.renameSync(tmp, this.file);
    }
    this._lastBlob = blob;
    return blob;
  }

  lock() { wipe(this._key); this._key = null; this.data = {}; }
}

module.exports = { EncryptedKeyStore, KeystoreError, DEFAULT_KDF };
