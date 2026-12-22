'use strict';
/**
 * Retention policy enforcement. Runs periodically and on demand (admin API).
 *  - Undelivered ciphertext older than MESSAGE_RETENTION_DAYS is deleted (30/60/90 ...).
 *  - Audit log rows older than AUDIT_RETENTION_DAYS are deleted.
 *  - Journal (escrow mode 'journal') rows older than JOURNAL_RETENTION_DAYS are deleted.
 *  - Expired revocation entries / refresh tokens and the replay window are cleaned up.
 * Every sweep itself is audited (counts only).
 */
const DAY = 24 * 3600 * 1000;

class RetentionService {
  constructor({ config, messages, tokens, audit }) {
    Object.assign(this, { config, messages, tokens, audit });
    this.timer = null;
  }

  run(now = Date.now()) {
    const c = this.config;
    const res = {
      ...this.messages.purgeOlderThan(now - c.retentionDays * DAY),
      journal: this.messages.purgeJournal(now - c.journalRetentionDays * DAY),
      replayIds: this.messages.purgeReplayWindow(now - Math.max(c.replayWindowSec * 2000, DAY)),
      audit: this.audit.purgeOlderThan(now - c.auditRetentionDays * DAY),
    };
    this.tokens.purgeExpired(now);
    this.audit.log('retention.sweep', { details: { ...res, retentionDays: c.retentionDays } });
    return res;
  }

  start() {
    this.timer = setInterval(() => { try { this.run(); } catch (e) { console.error('retention sweep failed', e); } }, this.config.retentionSweepMs);
    this.timer.unref();
  }

  stop() { clearInterval(this.timer); }
}

module.exports = { RetentionService };
