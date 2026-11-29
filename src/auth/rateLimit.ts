import net from 'node:net';
import type { Request, Response } from 'express';

export const PORTAL_RATE_LIMIT_MESSAGE =
  'تم إرسال طلبات متكررة خلال وقت قصير. يرجى الانتظار قليلاً ثم المحاولة مرة أخرى.';

export const OPS_RATE_LIMIT_MESSAGE = 'Too many requests. Please wait before retrying.';

export const DEFAULT_RATE_LIMIT_MAX_ENTRIES = 10_000;
const EVICTION_SAMPLE_SIZE = 64;
const PERIODIC_SWEEP_INTERVAL = 64;

export interface RateLimitCheckResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

export interface BoundedTokenBucketOptions {
  name: string;
  capacity: number;
  sustainedLimit: number;
  windowMs: number;
  maxEntries?: number;
  now?: () => number;
}

interface BucketEntry {
  tokens: number;
  lastRefillAtMs: number;
}

function expandIpv6ToHextets(rawIpv6: string): string[] | null {
  let addr = rawIpv6.toLowerCase();
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }

  // Handle trailing IPv4-embedded segment (e.g., 2001:db8::192.0.2.1)
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = addr.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Tail)) {
      return null;
    }
    const octets = ipv4Tail.split('.').map((part) => Number(part));
    const hi = ((octets[0] << 8) | octets[1]).toString(16).padStart(4, '0');
    const lo = ((octets[2] << 8) | octets[3]).toString(16).padStart(4, '0');
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let hextets: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) {
      return null;
    }
    hextets = [
      ...left,
      ...Array.from({ length: missing }, () => '0000'),
      ...right,
    ];
  } else {
    hextets = addr.split(':');
  }

  if (hextets.length !== 8) {
    return null;
  }

  return hextets.map((part) => part.padStart(4, '0'));
}

/**
 * Normalizes client IPs so IPv4-mapped IPv6 addresses match their IPv4 form
 * and native IPv6 clients are aggregated to their /64 network prefix to prevent
 * single-host IPv6 address churn inside rate-limit maps.
 */
export function normalizeClientIp(rawIp: string | undefined): string {
  if (!rawIp || typeof rawIp !== 'string') {
    return 'unknown';
  }

  let candidate = rawIp.trim();
  if (!candidate) {
    return 'unknown';
  }

  if (candidate.startsWith('[')) {
    const closingBracket = candidate.indexOf(']');
    if (closingBracket > 1) {
      candidate = candidate.slice(1, closingBracket);
    }
  } else if (candidate.includes('.') && candidate.includes(':') && !candidate.includes('::')) {
    const colonIdx = candidate.lastIndexOf(':');
    const maybeIpv4 = candidate.slice(0, colonIdx);
    if (net.isIPv4(maybeIpv4)) {
      candidate = maybeIpv4;
    }
  }

  const zoneIdx = candidate.indexOf('%');
  if (zoneIdx !== -1) {
    candidate = candidate.slice(0, zoneIdx);
  }

  if (candidate.toLowerCase().startsWith('::ffff:')) {
    const mapped = candidate.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) {
      return mapped;
    }
  }

  if (net.isIPv4(candidate)) {
    return candidate;
  }

  if (net.isIPv6(candidate)) {
    const hextets = expandIpv6ToHextets(candidate);
    if (hextets) {
      if (
        hextets[0] === '0000' &&
        hextets[1] === '0000' &&
        hextets[2] === '0000' &&
        hextets[3] === '0000' &&
        hextets[4] === '0000' &&
        hextets[5] === 'ffff'
      ) {
        const hi = Number.parseInt(hextets[6], 16);
        const lo = Number.parseInt(hextets[7], 16);
        return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      }
      return `${hextets[0]}:${hextets[1]}:${hextets[2]}:${hextets[3]}::/64`;
    }
    return candidate.toLowerCase();
  }

  return 'unknown';
}

/**
 * Reads only Express's trusted `req.ip` (governed by `app.set('trust proxy', 1)`),
 * never raw `X-Forwarded-For` headers directly.
 */
export function getClientIpFromRequest(req: Pick<Request, 'ip'>): string {
  return normalizeClientIp(req.ip);
}

export class BoundedTokenBucketLimiter {
  readonly name: string;
  readonly capacity: number;
  readonly sustainedLimit: number;
  readonly windowMs: number;
  readonly maxEntries: number;
  private readonly refillRatePerMs: number;
  private readonly now: () => number;
  private readonly store = new Map<string, BucketEntry>();
  private writeCounter = 0;

  constructor(options: BoundedTokenBucketOptions) {
    if (!Number.isFinite(options.capacity) || options.capacity <= 0) {
      throw new Error(`Rate limiter "${options.name}" requires capacity > 0.`);
    }
    if (!Number.isFinite(options.sustainedLimit) || options.sustainedLimit <= 0) {
      throw new Error(`Rate limiter "${options.name}" requires sustainedLimit > 0.`);
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new Error(`Rate limiter "${options.name}" requires windowMs > 0.`);
    }

    this.name = options.name;
    this.capacity = Math.floor(options.capacity);
    this.sustainedLimit = options.sustainedLimit;
    this.windowMs = options.windowMs;
    this.maxEntries = Math.max(
      1,
      Math.floor(options.maxEntries ?? DEFAULT_RATE_LIMIT_MAX_ENTRIES),
    );
    this.refillRatePerMs = this.sustainedLimit / this.windowMs;
    this.now = options.now ?? (() => Date.now());
  }

  get size(): number {
    return this.store.size;
  }

  clear(): void {
    this.store.clear();
    this.writeCounter = 0;
  }

  private computeRefilledTokens(entry: BucketEntry, nowMs: number): number {
    const elapsedMs = Math.max(0, nowMs - entry.lastRefillAtMs);
    return Math.min(this.capacity, entry.tokens + elapsedMs * this.refillRatePerMs);
  }

  private computeRetryAfterSeconds(currentTokens: number, cost: number): number {
    const deficit = Math.max(0, cost - currentTokens);
    if (deficit <= 0) {
      return 0;
    }
    const retryAfterMs = deficit / this.refillRatePerMs;
    return Math.max(1, Math.ceil(retryAfterMs / 1000));
  }

  private sweepIdleSample(nowMs: number, sampleLimit: number): void {
    let inspected = 0;
    for (const [key, entry] of this.store) {
      if (inspected >= sampleLimit) {
        break;
      }
      inspected += 1;
      if (this.computeRefilledTokens(entry, nowMs) >= this.capacity) {
        this.store.delete(key);
      }
    }
  }

  private evictIfFull(nowMs: number): void {
    if (this.store.size < this.maxEntries) {
      return;
    }

    // Phase A: Zero-state-loss sweep of fully refilled idle entries in oldest LRU sample
    this.sweepIdleSample(nowMs, EVICTION_SAMPLE_SIZE);
    if (this.store.size < this.maxEntries) {
      return;
    }

    // Phase B: Evict oldest entry with highest remaining tokens (>= 1 preferred over actively throttled)
    let inspected = 0;
    let bestNonBlockedKey: string | null = null;
    let bestNonBlockedTokens = -1;
    let oldestKey: string | null = null;

    for (const [key, entry] of this.store) {
      if (inspected >= EVICTION_SAMPLE_SIZE) {
        break;
      }
      inspected += 1;
      if (oldestKey === null) {
        oldestKey = key;
      }
      const tokens = this.computeRefilledTokens(entry, nowMs);
      if (tokens >= 1 && tokens > bestNonBlockedTokens) {
        bestNonBlockedTokens = tokens;
        bestNonBlockedKey = key;
      }
    }

    const victimKey = bestNonBlockedKey ?? oldestKey;
    if (victimKey !== null) {
      this.store.delete(victimKey);
    }
  }

  /**
   * Non-mutating check when allowed; refreshes LRU position if an existing key is
   * already throttled so actively hammered throttled keys remain at the MRU tail.
   */
  peek(key: string, cost = 1): RateLimitCheckResult {
    const nowMs = this.now();
    const existing = this.store.get(key);
    if (!existing) {
      return {
        allowed: this.capacity >= cost,
        limit: this.capacity,
        remaining: this.capacity,
        retryAfterSeconds: this.capacity >= cost ? 0 : this.computeRetryAfterSeconds(this.capacity, cost),
      };
    }

    const currentTokens = this.computeRefilledTokens(existing, nowMs);
    if (currentTokens >= cost) {
      return {
        allowed: true,
        limit: this.capacity,
        remaining: Math.floor(currentTokens),
        retryAfterSeconds: 0,
      };
    }

    // Touch LRU position on active throttled hit without inserting new entries
    this.store.delete(key);
    this.store.set(key, { tokens: currentTokens, lastRefillAtMs: nowMs });
    return {
      allowed: false,
      limit: this.capacity,
      remaining: 0,
      retryAfterSeconds: this.computeRetryAfterSeconds(currentTokens, cost),
    };
  }

  consume(key: string, cost = 1): RateLimitCheckResult {
    const nowMs = this.now();
    this.writeCounter += 1;
    if (this.writeCounter % PERIODIC_SWEEP_INTERVAL === 0) {
      this.sweepIdleSample(nowMs, EVICTION_SAMPLE_SIZE);
    }

    const existing = this.store.get(key);
    const currentTokens = existing
      ? this.computeRefilledTokens(existing, nowMs)
      : this.capacity;

    if (currentTokens >= cost) {
      const nextTokens = currentTokens - cost;
      if (existing) {
        this.store.delete(key);
      } else {
        this.evictIfFull(nowMs);
      }
      this.store.set(key, {
        tokens: nextTokens,
        lastRefillAtMs: nowMs,
      });
      return {
        allowed: true,
        limit: this.capacity,
        remaining: Math.floor(nextTokens),
        retryAfterSeconds: 0,
      };
    }

    if (existing) {
      this.store.delete(key);
    } else {
      this.evictIfFull(nowMs);
    }
    this.store.set(key, {
      tokens: currentTokens,
      lastRefillAtMs: nowMs,
    });

    return {
      allowed: false,
      limit: this.capacity,
      remaining: 0,
      retryAfterSeconds: this.computeRetryAfterSeconds(currentTokens, cost),
    };
  }
}

export function sendRateLimitExceeded(
  res: Response,
  result: RateLimitCheckResult,
  audience: 'portal' | 'ops' = 'portal',
) {
  const retryAfter = Math.max(1, result.retryAfterSeconds);
  res.setHeader('Retry-After', String(retryAfter));
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('RateLimit-Limit', String(result.limit));
  res.setHeader('RateLimit-Remaining', '0');
  res.setHeader('RateLimit-Reset', String(retryAfter));

  return res.status(429).json({
    error: audience === 'ops' ? OPS_RATE_LIMIT_MESSAGE : PORTAL_RATE_LIMIT_MESSAGE,
    code: 'RATE_LIMIT_EXCEEDED',
    retryAfterSeconds: retryAfter,
  });
}

export interface RateLimiterFactoryOptions {
  maxEntries?: number;
  now?: () => number;
}

export interface PortalRateLimiters {
  // Pre-auth IP & stateless crypto stores (strictly separated from post-auth stores)
  authSessionIp: BoundedTokenBucketLimiter;
  authSessionFailIp: BoundedTokenBucketLimiter;
  unauthIp: BoundedTokenBucketLimiter;
  natIp: BoundedTokenBucketLimiter;
  revokedSid: BoundedTokenBucketLimiter;
  preDbSid: BoundedTokenBucketLimiter;
  logoutSid: BoundedTokenBucketLimiter;
  bearerIp: BoundedTokenBucketLimiter;
  bearerFailIp: BoundedTokenBucketLimiter;
  testStatusIp: BoundedTokenBucketLimiter;

  // Post-Firebase / post-auth verified identity stores
  authSessionUid: BoundedTokenBucketLimiter;
  bearerUidMe: BoundedTokenBucketLimiter;
  bearerUidReqWrite: BoundedTokenBucketLimiter;
  bearerUidReqRead: BoundedTokenBucketLimiter;
  bearerUidTestCancel: BoundedTokenBucketLimiter;
  custMe: BoundedTokenBucketLimiter;
  custReqWrite: BoundedTokenBucketLimiter;
  custReqRead: BoundedTokenBucketLimiter;
  testCancel: BoundedTokenBucketLimiter;
}

export function createPortalRateLimiters(
  options: RateLimiterFactoryOptions = {},
): PortalRateLimiters {
  const maxEntries = options.maxEntries ?? DEFAULT_RATE_LIMIT_MAX_ENTRIES;
  const now = options.now;
  const make = (
    name: string,
    capacity: number,
    sustainedLimit: number,
    windowMs: number,
  ) =>
    new BoundedTokenBucketLimiter({
      name,
      capacity,
      sustainedLimit,
      windowMs,
      maxEntries,
      now,
    });

  return {
    // Pre-auth / pre-DB stores
    authSessionIp: make('auth:session:ip', 20, 30, 5 * 60_000),
    authSessionFailIp: make('auth:session:fail:ip', 10, 15, 5 * 60_000),
    unauthIp: make('unauth:ip', 15, 30, 5 * 60_000),
    natIp: make('nat:ip', 120, 300, 60_000),
    revokedSid: make('revoked-sid', 3, 5, 5 * 60_000),
    preDbSid: make('pre-db:sid', 30, 60, 60_000),
    logoutSid: make('logout:sid', 10, 20, 5 * 60_000),
    bearerIp: make('bearer:ip', 20, 30, 5 * 60_000),
    bearerFailIp: make('bearer:fail:ip', 10, 15, 5 * 60_000),
    testStatusIp: make('test:status:ip', 30, 60, 60_000),

    // Post-Firebase / post-auth stores
    authSessionUid: make('auth:session:uid', 5, 10, 10 * 60_000),
    bearerUidMe: make('bearer:uid:me', 20, 40, 60_000),
    bearerUidReqWrite: make('bearer:uid:req-write', 5, 10, 10 * 60_000),
    bearerUidReqRead: make('bearer:uid:req-read', 20, 60, 60_000),
    bearerUidTestCancel: make('bearer:uid:test-cancel', 10, 20, 5 * 60_000),
    custMe: make('cust:me', 20, 40, 60_000),
    custReqWrite: make('cust:req-write', 5, 10, 10 * 60_000),
    custReqRead: make('cust:req-read', 20, 60, 60_000),
    testCancel: make('cust:test-cancel', 10, 20, 5 * 60_000),
  };
}

export interface OpsRateLimiters {
  opsIp: BoundedTokenBucketLimiter;
  opsFailIp: BoundedTokenBucketLimiter;
  opsPreDbUid: BoundedTokenBucketLimiter;
  opsOperator: BoundedTokenBucketLimiter;
}

export function createOpsRateLimiters(
  options: RateLimiterFactoryOptions = {},
): OpsRateLimiters {
  const maxEntries = options.maxEntries ?? DEFAULT_RATE_LIMIT_MAX_ENTRIES;
  const now = options.now;
  const make = (
    name: string,
    capacity: number,
    sustainedLimit: number,
    windowMs: number,
  ) =>
    new BoundedTokenBucketLimiter({
      name,
      capacity,
      sustainedLimit,
      windowMs,
      maxEntries,
      now,
    });

  return {
    opsIp: make('ops:ip', 15, 30, 5 * 60_000),
    opsFailIp: make('ops:fail:ip', 10, 15, 5 * 60_000),
    opsPreDbUid: make('ops:pre-db:uid', 20, 60, 60_000),
    opsOperator: make('ops:operator', 20, 60, 60_000),
  };
}
