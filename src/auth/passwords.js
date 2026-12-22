'use strict';
/**
 * Password hashing with bcrypt (cost >= 12, enforced by config). bcrypt generates and
 * embeds a random 128-bit salt per hash. bcrypt silently truncates input at 72 bytes,
 * so we REJECT longer passwords instead of letting two different passwords collide.
 * (Argon2id would be preferred for new designs; bcrypt is used here per requirement and
 * remains acceptable per OWASP at cost >= 10.)
 */
const bcrypt = require('bcrypt');

const MIN_LEN = 12;
const MAX_BYTES = 72;

class PasswordPolicyError extends Error {}

function checkPolicy(password) {
  if (typeof password !== 'string') throw new PasswordPolicyError('password required');
  if (password.length < MIN_LEN) throw new PasswordPolicyError(`password must be at least ${MIN_LEN} characters`);
  if (Buffer.byteLength(password, 'utf8') > MAX_BYTES) throw new PasswordPolicyError(`password must be at most ${MAX_BYTES} bytes`);
}

let dummyHash = null;
async function hashPassword(password, cost) { checkPolicy(password); return bcrypt.hash(password, cost); }

/** Constant-work verify: when the user doesn't exist, still burn a bcrypt compare (anti user-enumeration timing). */
async function verifyPassword(password, hash, cost) {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > MAX_BYTES) password = '';
  if (!hash) {
    dummyHash ||= await bcrypt.hash('dummy-password-for-timing', cost);
    await bcrypt.compare(password, dummyHash);
    return false;
  }
  return bcrypt.compare(password, hash);
}

module.exports = { hashPassword, verifyPassword, checkPolicy, PasswordPolicyError };
