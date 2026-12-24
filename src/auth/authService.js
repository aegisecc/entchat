'use strict';
const { hashPassword, verifyPassword } = require('./passwords');

class AuthError extends Error {
  constructor(message, status = 401, code = 'unauthorized') { super(message); this.status = status; this.code = code; }
}

/**
 * Orchestrates registration, login (+TOTP), refresh rotation, logout and 2FA management.
 * Error messages for login are deliberately uniform ("invalid credentials") to avoid
 * leaking whether a username exists or is locked.
 */
class AuthService {
  constructor({ config, users, tokenStore, tokens, totp, audit }) {
    Object.assign(this, { config, users, tokenStore, tokens, totp, audit });
  }

  async register({ username, password, role = 'user' }, actorId = null) {
    if (typeof username !== 'string' || !/^[a-zA-Z0-9._-]{3,32}$/.test(username)) throw new AuthError('username must be 3-32 chars [a-zA-Z0-9._-]', 400, 'bad_request');
    if (this.users.byUsername(username)) throw new AuthError('username taken', 409, 'conflict');
    const passwordHash = await hashPassword(password, this.config.bcryptCost);
    const user = this.users.create({ username, passwordHash, role });
    this.audit.log('user.created', { actorId: actorId || user.id, subjectId: user.id, details: { role } });
    return { id: user.id, username: user.username, role: user.role };
  }

  _issueSession(user, meta) {
    const session = this.tokenStore.createSession(user.id, this.config.refreshTokenTtlSec);
    const refreshToken = this.tokenStore.issueRefresh(session.id, this.config.refreshTokenTtlSec);
    const { token } = this.tokens.signAccess(user, session.id);
    this.audit.log('auth.login.success', { actorId: user.id, subjectId: user.id, details: { sid: session.id, ip: meta.ip } });
    return { accessToken: token, refreshToken, expiresIn: this.config.accessTokenTtlSec, user: { id: user.id, username: user.username, role: user.role } };
  }

  async login({ username, password }, meta = {}) {
    const user = typeof username === 'string' ? this.users.byUsername(username) : null;
    const ok = await verifyPassword(password, user ? user.password_hash : null, this.config.bcryptCost);
    const fail = (reason) => {
      if (user) this.users.recordFailure(user.id, this.config.maxFailedLogins);
      this.audit.log('auth.login.failure', { subjectId: user ? user.id : null, details: { reason, ip: meta.ip } });
      return new AuthError('invalid credentials');
    };
    if (!user) throw fail('unknown_user');
    if (user.locked_until > Date.now()) throw fail('locked');
    if (!user.active) throw fail('inactive');
    if (!ok) throw fail('bad_password');
    if (user.totp_enabled) {
      // Password correct but second factor outstanding: don't reset failure counter yet.
      return { mfaRequired: true, mfaToken: this.tokens.signMfaChallenge(user) };
    }
    this.users.resetFailures(user.id);
    return this._issueSession(user, meta);
  }

  async loginTotp({ mfaToken, code }, meta = {}) {
    let p;
    try { p = this.tokens.verifyMfaChallenge(mfaToken); } catch { throw new AuthError('invalid or expired mfa token'); }
    const user = this.users.byId(p.sub);
    if (!user || !user.active || !user.totp_enabled) throw new AuthError('invalid credentials');
    if (user.locked_until > Date.now()) throw new AuthError('invalid credentials');
    const step = this.totp.verify(user.totp_secret_enc, code, user.totp_last_step);
    if (step === null) {
      this.users.recordFailure(user.id, this.config.maxFailedLogins);
      this.audit.log('auth.login.failure', { subjectId: user.id, details: { reason: 'bad_totp', ip: meta.ip } });
      throw new AuthError('invalid credentials');
    }
    this.users.setTotpLastStep(user.id, step);
    this.users.resetFailures(user.id);
    return this._issueSession(user, meta);
  }

  refresh(refreshToken) {
    if (typeof refreshToken !== 'string') throw new AuthError('invalid refresh token');
    const r = this.tokenStore.consumeRefresh(refreshToken);
    if (!r) throw new AuthError('invalid refresh token');
    if (r.reuse) {
      this.audit.log('auth.refresh.reuse_detected', { subjectId: r.reuse.userId, details: { sid: r.reuse.id } });
      throw new AuthError('refresh token reuse detected; session revoked');
    }
    const user = this.users.byId(r.session.userId);
    if (!user || !user.active) throw new AuthError('account inactive');
    const newRefresh = this.tokenStore.issueRefresh(r.session.id, this.config.refreshTokenTtlSec);
    const { token } = this.tokens.signAccess(user, r.session.id);
    return { accessToken: token, refreshToken: newRefresh, expiresIn: this.config.accessTokenTtlSec };
  }

  logout(auth) {
    this.tokenStore.revokeJti(auth.jti, auth.exp * 1000);
    this.tokenStore.revokeSession(auth.sid);
    this.audit.log('auth.logout', { actorId: auth.userId, subjectId: auth.userId, details: { sid: auth.sid } });
  }

  async totpSetup(userId) {
    const user = this.users.byId(userId);
    if (user.totp_enabled) throw new AuthError('2FA already enabled', 409, 'conflict');
    const e = await this.totp.createEnrollment(user.username);
    this.users.setTotp(userId, { secretEnc: e.secretEnc, enabled: false });
    return { secret: e.secret, otpauthUri: e.uri, qrDataUrl: e.qrDataUrl };
  }

  totpEnable(userId, code) {
    const user = this.users.byId(userId);
    if (!user.totp_secret_enc) throw new AuthError('run setup first', 400, 'bad_request');
    const step = this.totp.verify(user.totp_secret_enc, code, 0);
    if (step === null) throw new AuthError('invalid code', 400, 'bad_request');
    this.users.setTotp(userId, { secretEnc: user.totp_secret_enc, enabled: true });
    this.users.setTotpLastStep(userId, step);
    this.audit.log('auth.2fa.enabled', { actorId: userId, subjectId: userId });
  }

  async totpDisable(userId, { password, code }) {
    const user = this.users.byId(userId);
    if (!user.totp_enabled) throw new AuthError('2FA not enabled', 400, 'bad_request');
    const ok = await verifyPassword(password, user.password_hash, this.config.bcryptCost);
    const step = ok ? this.totp.verify(user.totp_secret_enc, code, user.totp_last_step) : null;
    if (!ok || step === null) {
      this.audit.log('auth.stepup.failure', { actorId: userId, subjectId: userId, details: { action: '2fa_disable' } });
      throw new AuthError('invalid credentials');
    }
    this.users.setTotp(userId, { secretEnc: null, enabled: false });
    this.audit.log('auth.2fa.disabled', { actorId: userId, subjectId: userId });
  }
}

module.exports = { AuthService, AuthError };
