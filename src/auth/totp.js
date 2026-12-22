'use strict';
/**
 * TOTP 2FA (RFC 6238) via otplib.
 *  - Secrets are encrypted at rest with `crypto_secretbox_easy` (XSalsa20-Poly1305) under
 *    TOTP_ENCRYPTION_KEY, so a DB leak alone does not yield working second factors.
 *  - Accepted codes are bound to their time step and `afterTimeStep` rejects any code at
 *    or before the last accepted step => a TOTP code cannot be replayed, even within its
 *    30-second validity window.
 *  - +/-1 step tolerance for clock skew.
 */
const { generateSecret, generateURI, verifySync } = require('otplib');
const QRCode = require('qrcode');
const { get, b64, utf8 } = require('../crypto/sodium');

class TotpService {
  constructor({ encryptionKeyHex, issuer }) {
    this.key = Uint8Array.from(Buffer.from(encryptionKeyHex, 'hex'));
    this.issuer = issuer;
  }

  encryptSecret(secret) {
    const s = get();
    const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
    return `${b64.enc(nonce)}.${b64.enc(s.crypto_secretbox_easy(utf8(secret), nonce, this.key))}`;
  }

  decryptSecret(enc) {
    const [n, c] = enc.split('.');
    return new TextDecoder().decode(get().crypto_secretbox_open_easy(b64.dec(c), b64.dec(n), this.key));
  }

  async createEnrollment(username) {
    const secret = generateSecret();
    const uri = generateURI({ issuer: this.issuer, label: username, secret });
    const qrDataUrl = await QRCode.toDataURL(uri);
    return { secret, uri, qrDataUrl, secretEnc: this.encryptSecret(secret) };
  }

  /** Returns the accepted time step, or null. */
  verify(secretEnc, code, lastStep = 0) {
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
    const secret = this.decryptSecret(secretEnc);
    const r = verifySync({ secret, token: code, epochTolerance: 30, afterTimeStep: lastStep || undefined });
    return r && r.valid ? r.timeStep : null;
  }
}

module.exports = { TotpService };
