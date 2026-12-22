'use strict';
/**
 * In-process fixed-window rate limiter + token bucket. For multi-instance deployments,
 * replace with a shared store (Redis) - see README "Known limitations".
 */
class WindowLimiter {
  constructor({ limit, windowMs }) { this.limit = limit; this.windowMs = windowMs; this.hits = new Map(); }
  /** @returns {boolean} true if allowed */
  hit(key, now = Date.now()) {
    let e = this.hits.get(key);
    if (!e || now - e.start >= this.windowMs) { e = { start: now, n: 0 }; this.hits.set(key, e); }
    e.n += 1;
    if (this.hits.size > 100_000) this.gc(now);
    return e.n <= this.limit;
  }
  gc(now = Date.now()) { for (const [k, e] of this.hits) if (now - e.start >= this.windowMs) this.hits.delete(k); }
}

class TokenBucket {
  constructor({ ratePerSec, burst }) { this.rate = ratePerSec; this.burst = burst; this.tokens = burst; this.last = Date.now(); }
  take(n = 1) {
    const now = Date.now();
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.last) / 1000) * this.rate);
    this.last = now;
    if (this.tokens < n) return false;
    this.tokens -= n;
    return true;
  }
}

function limitMiddleware(limiter, keyFn) {
  return (req, res, next) => {
    if (limiter.hit(keyFn(req))) return next();
    res.set('Retry-After', String(Math.ceil(limiter.windowMs / 1000)));
    return res.status(429).json({ error: 'rate_limited' });
  };
}

module.exports = { WindowLimiter, TokenBucket, limitMiddleware };
