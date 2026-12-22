'use strict';
/**
 * Access tokens: HS256 JWTs, 15-minute lifetime, carrying sub/role/sid/jti.
 *  - `algorithms: ['HS256']` is pinned on verify to block alg-confusion ("none", RS/HS swap).
 *  - iss/aud are checked so tokens from other services sharing the secret are rejected.
 *  - Verification also consults server-side state: the jti revocation list, the session
 *    (refresh family) revocation flag, and whether the user is still active. This makes
 *    logout, deactivation and theft detection effective immediately rather than at expiry.
 *  - Secret rotation: tokens are always SIGNED with JWT_SECRET; during a rotation window
 *    they are also VERIFIED against JWT_SECRET_PREVIOUS so live sessions survive the change.
 */
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

class TokenService {
  constructor({ config, tokenStore, users }) {
    Object.assign(this, { config, tokenStore, users });
  }

  signAccess(user, sessionId) {
    const jti = crypto.randomUUID();
    const token = jwt.sign({ role: user.role, sid: sessionId, typ: 'access' }, this.config.jwtSecret, {
      algorithm: 'HS256', expiresIn: this.config.accessTokenTtlSec, subject: user.id, jwtid: jti,
      issuer: this.config.jwtIssuer, audience: 'entchat-api',
    });
    return { token, jti };
  }

  /** Short-lived token proving password success, exchanged for a session after TOTP. */
  signMfaChallenge(user) {
    return jwt.sign({ typ: 'mfa' }, this.config.jwtSecret, {
      algorithm: 'HS256', expiresIn: 300, subject: user.id, jwtid: crypto.randomUUID(), issuer: this.config.jwtIssuer, audience: 'entchat-mfa',
    });
  }

  _verify(token, audience) {
    const opts = { algorithms: ['HS256'], issuer: this.config.jwtIssuer, audience };
    try { return jwt.verify(token, this.config.jwtSecret, opts); } catch (e) {
      if (this.config.jwtSecretPrevious && e.name === 'JsonWebTokenError') return jwt.verify(token, this.config.jwtSecretPrevious, opts);
      throw e;
    }
  }

  verifyMfaChallenge(token) {
    const p = this._verify(token, 'entchat-mfa');
    if (p.typ !== 'mfa' || this.tokenStore.isJtiRevoked(p.jti)) throw new Error('invalid mfa token');
    this.tokenStore.revokeJti(p.jti, p.exp * 1000); // single use
    return p;
  }

  /** Throws on any invalidity. Returns { userId, role, sid, jti, exp }. */
  verifyAccess(token) {
    const p = this._verify(token, 'entchat-api');
    if (p.typ !== 'access') throw new Error('wrong token type');
    if (this.tokenStore.isJtiRevoked(p.jti)) throw new Error('token revoked');
    if (!this.tokenStore.sessionActive(p.sid)) throw new Error('session revoked');
    const u = this.users.byId(p.sub);
    if (!u || !u.active) throw new Error('account inactive');
    return { userId: p.sub, role: u.role, sid: p.sid, jti: p.jti, exp: p.exp };
  }
}

module.exports = { TokenService };
