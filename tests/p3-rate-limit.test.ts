import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { createApp } from '../server.ts';
import {
  FirebaseAuthVerificationError,
  requireCustomerAuth,
} from '../src/auth/middleware.ts';
import {
  BoundedTokenBucketLimiter,
  createOpsRateLimiters,
  createPortalRateLimiters,
  normalizeClientIp,
} from '../src/auth/rateLimit.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
  hashSessionId,
} from '../src/auth/session.ts';
import { REQUIRED_DEV_DB_NAME, TEST_MODE_HEADER_NAME } from '../src/config/testMode.ts';
import type { CustomerRow, CustomerSessionRow, InternalOperatorRow, ProfileRequestRow } from '../src/db/schema.ts';
import { DuplicateActiveRequestError } from '../src/db/repositories/profileRequestRepo.ts';
import { createOpsRouter } from '../src/ops/router.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';
import {
  createCustomerAuthCoordinator,
  type SessionSyncFirebaseUser,
} from '../src/portal/context/AuthContext.tsx';
import { FICTIONAL_TEST_BUSINESS_PRESET, type CustomerProfile } from '../src/shared/contracts.ts';

const TRUSTED_ORIGIN = 'https://dev-preview.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex');

function makeDevEnv(overrides: Partial<NodeJS.ProcessEnv> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'development',
    PORT: '0',
    SQL_HOST: '/cloudsql/test-instance',
    SQL_DB_NAME: REQUIRED_DEV_DB_NAME,
    SQL_USER: 'ai_studio_app_user',
    SQL_PASSWORD: 'dev-test-password',
    APP_URL: TRUSTED_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
    ENABLE_TEST_MODE: 'true',
    INTERNAL_OPERATOR_EMAILS: 'ops-allow-1@raas.sa,ops-allow-2@raas.sa',
    ...overrides,
  };
}

function makeCustomers(): Record<string, CustomerRow> {
  const now = new Date('2026-11-27T00:00:00.000Z');
  return {
    'uid-a': {
      id: 101,
      firebaseUid: 'uid-a',
      email: 'cust-a@example.invalid',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    },
    'uid-b': {
      id: 202,
      firebaseUid: 'uid-b',
      email: 'cust-b@example.invalid',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    },
  };
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.forged-signature`;
}

function extractCookiePair(setCookies: string[], cookieName: string): string {
  const matched = setCookies.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  return matched.split(';')[0];
}

interface RateLimitHarnessOptions {
  env?: NodeJS.ProcessEnv;
  now?: () => number;
  portalLimiters?: ReturnType<typeof createPortalRateLimiters>;
  opsLimiters?: ReturnType<typeof createOpsRateLimiters>;
  firebaseFailure?: { code: string; statusCode: number; message: string } | null;
}

async function startRateLimitTestServer(options: RateLimitHarnessOptions = {}) {
  const prevHmr = process.env.DISABLE_HMR;
  process.env.DISABLE_HMR = 'true';

  const env = options.env ?? makeDevEnv();
  const customersByUid = makeCustomers();
  const sessions = new Map<string, CustomerSessionRow>();
  const requests: ProfileRequestRow[] = [];
  let nextSessionId = 1;
  let nextRequestId = 1;
  let verifyBearerCalls = 0;
  let getCustomerByUidCalls = 0;
  let upsertCustomerCalls = 0;
  let createSessionCalls = 0;
  let findSessionByHashCalls = 0;
  let revokeSessionByHashCalls = 0;
  let findActiveInternalOperatorCalls = 0;
  let evaluateTestModeCalls = 0;
  let firebaseFailure = options.firebaseFailure ?? null;

  const verifyBearerToken = async (authHeader: string | undefined): Promise<DecodedIdToken | null> => {
    verifyBearerCalls += 1;
    if (firebaseFailure) {
      throw new FirebaseAuthVerificationError(
        firebaseFailure.code,
        firebaseFailure.statusCode,
        firebaseFailure.message,
      );
    }
    if (authHeader === 'Bearer token-a') {
      return {
        uid: 'uid-a',
        email: 'cust-a@example.invalid',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-b') {
      return {
        uid: 'uid-b',
        email: 'cust-b@example.invalid',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-unverified') {
      return {
        uid: 'uid-unverified',
        email: 'unverified@example.invalid',
        email_verified: false,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-ops-allow-1') {
      return {
        uid: 'ops-uid-allow-1',
        email: 'ops-allow-1@raas.sa',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-ops-allow-2') {
      return {
        uid: 'ops-uid-allow-2',
        email: 'ops-allow-2@raas.sa',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-ops-db') {
      return {
        uid: 'ops-uid-db',
        email: 'ops-db@raas.sa',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (authHeader === 'Bearer token-revoked') {
      throw new FirebaseAuthVerificationError(
        'TOKEN_REVOKED',
        401,
        'انتهت صلاحية الجلسة أو تم إلغاؤها.',
      );
    }
    return null;
  };

  const portalLimiters = options.portalLimiters ?? createPortalRateLimiters({ now: options.now });
  const opsLimiters = options.opsLimiters ?? createOpsRateLimiters({ now: options.now });

  const portalRouter = createPortalRouter({
    getEnv: () => env,
    rateLimiters: portalLimiters,
    verifyBearerToken,
    getCustomerByUid: async (uid) => {
      getCustomerByUidCalls += 1;
      return customersByUid[uid] ?? null;
    },
    upsertCustomerFromAuth: async (input) => {
      upsertCustomerCalls += 1;
      return {
        customer: customersByUid[input.firebaseUid],
        isNewCustomer: false,
      };
    },
    getActiveRequestForCustomer: async (customerId) => {
      const matches = requests
        .filter((r) => r.customerId === customerId && r.status !== 'cancelled')
        .sort((a, b) => b.updatedAt.getTime() - a.updatedAt.getTime());
      return matches[0] ?? null;
    },
    createCustomerProfileRequest: async (input) => {
      const existingActive = requests.find(
        (r) => r.customerId === input.customerId && r.status !== 'cancelled',
      );
      if (existingActive) {
        throw new DuplicateActiveRequestError();
      }
      const now = new Date();
      const row: ProfileRequestRow = {
        id: nextRequestId++,
        customerId: input.customerId,
        status: 'submitted',
        businessName: input.businessName,
        businessCategory: input.businessCategory,
        businessType: input.businessType,
        city: input.city,
        district: input.district,
        addressOrServiceArea: input.addressOrServiceArea,
        phone: input.phone,
        workingHours: input.workingHours,
        websiteUrl: input.websiteUrl,
        createdAt: now,
        updatedAt: now,
      };
      requests.push(row);
      return row;
    },
    getProfileRequestByIdForCustomer: async (requestId, customerId) =>
      requests.find((r) => r.id === requestId && r.customerId === customerId) ?? null,
    cancelCustomerProfileRequest: async (requestId, customerId) => {
      const row = requests.find(
        (r) => r.id === requestId && r.customerId === customerId && r.status !== 'cancelled',
      );
      if (!row) return null;
      row.status = 'cancelled';
      row.updatedAt = new Date();
      return row;
    },
    createCustomerSession: async (input) => {
      createSessionCalls += 1;
      const row: CustomerSessionRow = {
        id: nextSessionId++,
        customerId: input.customerId,
        sidHash: input.sidHash,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
        revokedAt: null,
      };
      sessions.set(input.sidHash, row);
      return row;
    },
    findCustomerSessionByHash: async (sidHash) => {
      findSessionByHashCalls += 1;
      return sessions.get(sidHash) ?? null;
    },
    revokeCustomerSessionByHash: async (sidHash, customerId) => {
      revokeSessionByHashCalls += 1;
      const existing = sessions.get(sidHash);
      if (!existing || existing.customerId !== customerId || existing.revokedAt !== null) {
        return false;
      }
      existing.revokedAt = new Date();
      return true;
    },
    maintainCustomerSessions: async () => ({
      deletedExpiredCount: 0,
      deletedOldRevokedCount: 0,
      revokedExcessActiveCount: 0,
      remainingActiveCount: 1,
    }),
    evaluateTestMode: async () => {
      evaluateTestModeCalls += 1;
      return {
        enabled: true,
        nodeEnv: 'development',
        configuredDbName: REQUIRED_DEV_DB_NAME,
        actualDbName: REQUIRED_DEV_DB_NAME,
        flagEnabled: true,
        reasonCode: 'ENABLED',
      };
    },
  });

  const opsRouter = createOpsRouter({
    getEnv: () => env,
    rateLimiters: opsLimiters,
    verifyBearerToken,
    findActiveInternalOperator: async (_uid, email): Promise<InternalOperatorRow | null> => {
      findActiveInternalOperatorCalls += 1;
      if (email.toLowerCase() === 'ops-db@raas.sa') {
        const now = new Date();
        return {
          id: 77,
          firebaseUid: 'ops-uid-db',
          email: 'ops-db@raas.sa',
          role: 'admin',
          isActive: true,
          createdAt: now,
          updatedAt: now,
        };
      }
      return null;
    },
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p3-rl-'));
  fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');

  const app = await createApp({
    isProduction: true,
    rootDir: tmpDir,
    portalRouter,
    opsRouter,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    sessions,
    requests,
    portalLimiters,
    opsLimiters,
    getVerifyBearerCalls: () => verifyBearerCalls,
    resetVerifyBearerCalls: () => {
      verifyBearerCalls = 0;
    },
    getCustomerByUidCalls: () => getCustomerByUidCalls,
    resetCustomerByUidCalls: () => {
      getCustomerByUidCalls = 0;
    },
    getUpsertCustomerCalls: () => upsertCustomerCalls,
    resetUpsertCustomerCalls: () => {
      upsertCustomerCalls = 0;
    },
    getCreateSessionCalls: () => createSessionCalls,
    resetCreateSessionCalls: () => {
      createSessionCalls = 0;
    },
    getFindSessionByHashCalls: () => findSessionByHashCalls,
    resetFindSessionByHashCalls: () => {
      findSessionByHashCalls = 0;
    },
    getRevokeSessionByHashCalls: () => revokeSessionByHashCalls,
    resetRevokeSessionByHashCalls: () => {
      revokeSessionByHashCalls = 0;
    },
    getFindActiveInternalOperatorCalls: () => findActiveInternalOperatorCalls,
    resetFindActiveInternalOperatorCalls: () => {
      findActiveInternalOperatorCalls = 0;
    },
    getEvaluateTestModeCalls: () => evaluateTestModeCalls,
    resetEvaluateTestModeCalls: () => {
      evaluateTestModeCalls = 0;
    },
    setFirebaseFailure: (next: { code: string; statusCode: number; message: string } | null) => {
      firebaseFailure = next;
    },
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
      if (prevHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevHmr;
      }
    },
  };
}

async function loginAs(baseUrl: string, bearerToken: string) {
  const res = await fetch(`${baseUrl}/api/auth/session`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${bearerToken}`,
      Origin: TRUSTED_ORIGIN,
    },
  });
  assert.equal(res.status, 200);
  const cookie = extractCookiePair(res.headers.getSetCookie(), CUSTOMER_SESSION_COOKIE);
  const body = (await res.json()) as { csrfToken: string; customer: { id: number } };
  const sidPayload = JSON.parse(
    Buffer.from(cookie.slice(`${CUSTOMER_SESSION_COOKIE}=`.length).split('.')[0], 'base64url').toString('utf8'),
  ) as { sid: string };
  return {
    cookie,
    csrfToken: body.csrfToken,
    customerId: body.customer.id,
    sidHash: hashSessionId(sidPayload.sid),
  };
}

describe('Phase 3 — Application-Level Rate Limiting', () => {
  it('1. BoundedTokenBucketLimiter enforces capacity, continuous refill, and accurate Retry-After math', () => {
    let nowMs = 1_000_000;
    // capacity 3, sustained 6 tokens per 60_000ms => 1 token every 10_000ms
    const limiter = new BoundedTokenBucketLimiter({
      name: 'test:bucket',
      capacity: 3,
      sustainedLimit: 6,
      windowMs: 60_000,
      now: () => nowMs,
    });

    assert.equal(limiter.consume('key-1').remaining, 2);
    assert.equal(limiter.consume('key-1').remaining, 1);
    assert.equal(limiter.consume('key-1').remaining, 0);

    const blocked = limiter.consume('key-1');
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);
    assert.equal(blocked.retryAfterSeconds, 10);

    // Advance 4s (0.4 tokens accumulated, deficit 0.6 => 6s Retry-After)
    nowMs += 4_000;
    const stillBlocked = limiter.peek('key-1');
    assert.equal(stillBlocked.allowed, false);
    assert.equal(stillBlocked.retryAfterSeconds, 6);

    // Advance 6s more (total 10s => 1 full token refilled)
    nowMs += 6_000;
    const allowed = limiter.consume('key-1');
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.remaining, 0);
    assert.equal(allowed.retryAfterSeconds, 0);
  });

  it('2. Bounded memory & eviction preserves actively throttled keys and isolates pre-auth/post-auth stores', () => {
    let nowMs = 10_000;
    const limiter = new BoundedTokenBucketLimiter({
      name: 'test:evict',
      capacity: 2,
      sustainedLimit: 2,
      windowMs: 60_000,
      maxEntries: 5,
      now: () => nowMs,
    });

    // Exhaust attacker key so tokens === 0
    assert.equal(limiter.consume('attacker').allowed, true);
    assert.equal(limiter.consume('attacker').allowed, true);
    assert.equal(limiter.consume('attacker').allowed, false);

    // Insert 4 non-blocked keys with 1 remaining token each
    for (let i = 1; i <= 4; i++) {
      nowMs += 100;
      assert.equal(limiter.consume(`visitor-${i}`).allowed, true);
    }
    assert.equal(limiter.size, 5);

    // Flood 20 new distinct keys under tight window (non-refilled); attacker remains throttled via Phase B eviction
    for (let i = 5; i <= 25; i++) {
      nowMs += 10;
      limiter.consume(`flood-${i}`);
      assert.ok(limiter.size <= 5);
      // Attacker continuously hammers and peeks -> remains throttled
      assert.equal(limiter.peek('attacker').allowed, false);
    }

    // Advance 2 minutes -> idle entries fully refilled -> Phase A sweeps idle entries cleanly
    nowMs += 120_000;
    limiter.consume('fresh-key');
    assert.ok(limiter.size <= 5);

    // Store isolation check in createPortalRateLimiters
    const portalLimiters = createPortalRateLimiters({ maxEntries: 50 });
    for (let i = 0; i < 50; i++) {
      portalLimiters.unauthIp.consume(`198.51.100.${i}`);
    }
    assert.equal(portalLimiters.unauthIp.size, 50);
    assert.equal(portalLimiters.custMe.size, 0);
    assert.equal(portalLimiters.custReqWrite.size, 0);
    assert.equal(portalLimiters.revokedSid.size, 0);
  });

  it('3. Normalizes IPv6 /64, IPv4-mapped IPv6, and resists leftmost X-Forwarded-For spoofing', async () => {
    assert.equal(normalizeClientIp('::ffff:198.51.100.7'), '198.51.100.7');
    assert.equal(normalizeClientIp('198.51.100.7:54321'), '198.51.100.7');
    assert.equal(
      normalizeClientIp('2001:db8:abcd:0001::1'),
      normalizeClientIp('2001:db8:abcd:0001:ffff:aaaa:bbbb:9999'),
    );
    assert.equal(normalizeClientIp('2001:db8:abcd:1::1%eth0'), '2001:0db8:abcd:0001::/64');
    assert.notEqual(
      normalizeClientIp('2001:db8:abcd:0001::1'),
      normalizeClientIp('2001:db8:abcd:0002::1'),
    );

    const srv = await startRateLimitTestServer();
    try {
      // Simulate Cloud Run (trust proxy = 1): rightmost entry in X-Forwarded-For is the
      // proxy-appended client IP (198.51.100.50); rotating leftmost spoofed entries must NOT
      // evade the bucket.
      for (let i = 0; i < 15; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: {
            'X-Forwarded-For': `203.0.113.${i + 10}, 10.0.0.${i + 1}, 198.51.100.50`,
          },
        });
        assert.equal(res.status, 401);
      }

      const blocked = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          'X-Forwarded-For': '203.0.113.250, 198.51.100.50',
        },
      });
      assert.equal(blocked.status, 429);
      assert.equal(blocked.headers.get('cache-control'), 'no-store');
      assert.ok(Number(blocked.headers.get('retry-after')) >= 1);
      const body = (await blocked.json()) as { error: string; code: string; retryAfterSeconds: number };
      assert.equal(body.code, 'RATE_LIMIT_EXCEEDED');
      assert.equal(JSON.stringify(body).includes('198.51.100.50'), false);
      assert.equal(JSON.stringify(body).includes('203.0.113'), false);
    } finally {
      await srv.close();
    }
  });

  it('4. Stops pre-Firebase floods BEFORE verifyBearerToken and ignores unverified JWT uid claims', async () => {
    const srv = await startRateLimitTestServer();
    try {
      // 10 failed attempts on POST /api/auth/session with rotating unverified JWT uid claims
      for (let i = 0; i < 10; i++) {
        const forgedJwt = makeFakeJwt({ uid: `forged-uid-${i}`, sub: `forged-uid-${i}` });
        const res = await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${forgedJwt}`,
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(res.status, 401);
      }
      assert.equal(srv.getVerifyBearerCalls(), 10);

      // 11th request must be rejected with 429 BEFORE verifyBearerToken runs
      const throttledSession = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${makeFakeJwt({ uid: 'forged-uid-new' })}`,
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(throttledSession.status, 429);
      assert.equal(srv.getVerifyBearerCalls(), 10);

      // Bearer path on GET /api/auth/me enforces bearerFailIp BEFORE verifyBearerToken
      srv.resetVerifyBearerCalls();
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: {
            Authorization: `Bearer ${makeFakeJwt({ uid: `bearer-forged-${i}` })}`,
          },
        });
        assert.equal(res.status, 401);
      }
      assert.equal(srv.getVerifyBearerCalls(), 10);

      const throttledBearerMe = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-a' },
      });
      assert.equal(throttledBearerMe.status, 429);
      assert.equal(srv.getVerifyBearerCalls(), 10);

      // Ops endpoint enforces opsFailIp BEFORE verifyBearerToken
      srv.resetVerifyBearerCalls();
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`${srv.baseUrl}/api/ops/me`, {
          headers: {
            Authorization: `Bearer ${makeFakeJwt({ uid: `ops-forged-${i}` })}`,
          },
        });
        assert.equal(res.status, 401);
      }
      assert.equal(srv.getVerifyBearerCalls(), 10);

      const throttledOps = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(throttledOps.status, 429);
      assert.equal(srv.getVerifyBearerCalls(), 10);
      const opsBody = (await throttledOps.json()) as { code: string; retryAfterSeconds: number };
      assert.equal(opsBody.code, 'RATE_LIMIT_EXCEEDED');
    } finally {
      await srv.close();
    }
  });

  it('5. Does NOT charge failure penalty buckets on HTTP 503 Firebase infrastructure failures', async () => {
    const srv = await startRateLimitTestServer({
      firebaseFailure: {
        code: 'AUTH_VERIFICATION_UNAVAILABLE',
        statusCode: 503,
        message: 'تعذر التحقق من الهوية في الوقت الحالي.',
      },
    });
    try {
      // 12 Firebase 503 outages on POST /api/auth/session (< authSessionIp burst 20, > authSessionFailIp burst 10)
      for (let i = 0; i < 12; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: {
            Authorization: 'Bearer token-a',
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(res.status, 503);
      }
      // authSessionFailIp must still have full capacity (10 tokens left), so once Firebase recovers Customer A succeeds!
      srv.setFirebaseFailure(null);
      const recoveredSession = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(recoveredSession.status, 200);

      // Same 503 non-charging check on Bearer GET /api/auth/me and GET /api/ops/me
      srv.setFirebaseFailure({
        code: 'AUTH_VERIFICATION_UNAVAILABLE',
        statusCode: 503,
        message: 'تعذر التحقق من الهوية في الوقت الحالي.',
      });
      for (let i = 0; i < 12; i++) {
        const bearerRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: { Authorization: 'Bearer token-a' },
        });
        assert.equal(bearerRes.status, 503);

        const opsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
          headers: { Authorization: 'Bearer token-ops-db' },
        });
        assert.equal(opsRes.status, 503);
      }

      srv.setFirebaseFailure(null);
      const recoveredBearer = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-a' },
      });
      assert.equal(recoveredBearer.status, 200);

      const recoveredOps = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(recoveredOps.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('6. Throttles revoked cookies pre-DB by sidHash without affecting Customer A active session or Customer B on same IP', async () => {
    const srv = await startRateLimitTestServer();
    try {
      const revokedSessionA = await loginAs(srv.baseUrl, 'token-a');
      const activeSessionA = await loginAs(srv.baseUrl, 'token-a');
      const sessionB = await loginAs(srv.baseUrl, 'token-b');

      // Revoke first session of Customer A
      const logoutRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: revokedSessionA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: revokedSessionA.csrfToken,
        },
      });
      assert.equal(logoutRes.status, 200);

      // Hammer GET /api/auth/me with the revoked cookie: only 3 attempts reach DB lookup; 4th+ blocked pre-DB!
      srv.resetFindSessionByHashCalls();
      for (let i = 0; i < 3; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: { Cookie: revokedSessionA.cookie },
        });
        assert.equal(res.status, 401);
      }
      assert.equal(srv.getFindSessionByHashCalls(), 3);

      for (let i = 0; i < 5; i++) {
        const blocked = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: { Cookie: revokedSessionA.cookie },
        });
        assert.equal(blocked.status, 429);
      }
      assert.equal(srv.getFindSessionByHashCalls(), 3);

      // Customer A's other active session and Customer B on the exact same NAT IP continue succeeding!
      const meActiveA = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: activeSessionA.cookie },
      });
      assert.equal(meActiveA.status, 200);

      const meB = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: sessionB.cookie },
      });
      assert.equal(meB.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('7. Shared-IP customer isolation: unauth floods, custReqWrite limits, logout sidHash-only key, and pre-DB Test-Mode protection', async () => {
    const srv = await startRateLimitTestServer();
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');
      const authB = await loginAs(srv.baseUrl, 'token-b');

      // Exhaust unauthIp (15 missing-cookie 401s + more 429s) on the same shared IP
      for (let i = 0; i < 15; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/me`);
        assert.equal(res.status, 401);
      }
      const unauthBlocked = await fetch(`${srv.baseUrl}/api/auth/me`);
      assert.equal(unauthBlocked.status, 429);

      // Unauthenticated POST /api/customer/requests with X-RaaS-Test-Mode never runs evaluateTestMode() DB check
      const testModeUnauth = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Origin: TRUSTED_ORIGIN,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(testModeUnauth.status, 429);
      assert.equal(srv.getEvaluateTestModeCalls(), 0);

      // Customer B with valid cookie on the SAME IP is completely unaffected by unauthIp exhaustion
      const meB = await fetch(`${srv.baseUrl}/api/auth/me`, { headers: { Cookie: authB.cookie } });
      assert.equal(meB.status, 200);

      // Customer A exhausts custReqWrite (5 requests: 1st creates 201, next 4 hit 409 duplicate) -> 6th returns 429
      const firstWrite = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(firstWrite.status, 201);

      for (let i = 0; i < 4; i++) {
        const dup = await fetch(`${srv.baseUrl}/api/customer/requests`, {
          method: 'POST',
          headers: {
            Cookie: authA.cookie,
            Origin: TRUSTED_ORIGIN,
            [CSRF_HEADER_NAME]: authA.csrfToken,
            [TEST_MODE_HEADER_NAME]: 'true',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
        });
        assert.equal(dup.status, 409);
      }

      const evalCallsBeforeAWriteBlocked = srv.getEvaluateTestModeCalls();
      const writeBlockedA = await fetch(`${srv.baseUrl}/api/test-mode/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(writeBlockedA.status, 429);
      assert.equal(srv.getEvaluateTestModeCalls(), evalCallsBeforeAWriteBlocked);

      // Customer B on the SAME shared IP still submits their profile request cleanly!
      const writeB = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authB.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authB.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(writeB.status, 201);

      // Verify POST /api/auth/logout keys by sidHash (never sessionPayload.cid):
      // Same Customer A has two valid sessions; exhausting logout on sessionA1 (10 hits) blocks sessionA1
      // while sessionA2 (same cid = 101, different sidHash) still logs out cleanly!
      const sessionA1 = await loginAs(srv.baseUrl, 'token-a');
      const sessionA2 = await loginAs(srv.baseUrl, 'token-a');
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/logout`, {
          method: 'POST',
          headers: {
            Cookie: sessionA1.cookie,
            Origin: TRUSTED_ORIGIN,
            [CSRF_HEADER_NAME]: sessionA1.csrfToken,
          },
        });
        assert.equal(res.status, 200);
      }
      const revokesBeforeBlockedLogout = srv.getRevokeSessionByHashCalls();
      const logoutBlockedA1 = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: sessionA1.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: sessionA1.csrfToken,
        },
      });
      assert.equal(logoutBlockedA1.status, 429);
      assert.equal(srv.getRevokeSessionByHashCalls(), revokesBeforeBlockedLogout);

      const logoutOkA2 = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: sessionA2.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: sessionA2.csrfToken,
        },
      });
      assert.equal(logoutOkA2.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('8. Ops limiter isolates env-allowlisted id=0 operators by firebaseUid rather than collapsing on id=0', async () => {
    let nowMs = 1_000_000;
    const opsLimiters = createOpsRateLimiters({ now: () => nowMs });
    // Widen opsIp/opsPreDbUid via higher-rate instances so we exercise opsOperator isolation directly
    const customOpsLimiters = {
      ...opsLimiters,
      opsIp: new BoundedTokenBucketLimiter({
        name: 'ops:ip:wide',
        capacity: 100,
        sustainedLimit: 100,
        windowMs: 60_000,
        now: () => nowMs,
      }),
      opsPreDbUid: new BoundedTokenBucketLimiter({
        name: 'ops:pre-db:wide',
        capacity: 100,
        sustainedLimit: 100,
        windowMs: 60_000,
        now: () => nowMs,
      }),
    };

    const srv = await startRateLimitTestServer({
      opsLimiters: customOpsLimiters,
      now: () => nowMs,
    });
    try {
      // Allowlisted operator 1 (id === 0) uses all 20 opsOperator tokens
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${srv.baseUrl}/api/ops/me`, {
          headers: { Authorization: 'Bearer token-ops-allow-1' },
        });
        assert.equal(res.status, 200);
        const body = (await res.json()) as { operator: { id: number; email: string } };
        assert.equal(body.operator.id, 0);
      }

      const blockedOp1 = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-allow-1' },
      });
      assert.equal(blockedOp1.status, 429);

      // Allowlisted operator 2 (also id === 0, distinct firebaseUid) AND DB operator (id === 77) stay unaffected!
      const okOp2 = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-allow-2' },
      });
      assert.equal(okOp2.status, 200);
      assert.equal(
        ((await okOp2.json()) as { operator: { email: string } }).operator.email,
        'ops-allow-2@raas.sa',
      );

      const okOpDb = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(okOpDb.status, 200);
      assert.equal(((await okOpDb.json()) as { operator: { id: number } }).operator.id, 77);
    } finally {
      await srv.close();
    }
  });

  it('9. GET /api/health remains exempt even when all portal and ops IP buckets are exhausted', async () => {
    const srv = await startRateLimitTestServer();
    try {
      for (let i = 0; i < 16; i++) {
        await fetch(`${srv.baseUrl}/api/auth/me`);
      }
      for (let i = 0; i < 11; i++) {
        await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: { Authorization: 'Bearer invalid', Origin: TRUSTED_ORIGIN },
        });
      }
      for (let i = 0; i < 11; i++) {
        await fetch(`${srv.baseUrl}/api/ops/me`, {
          headers: { Authorization: 'Bearer invalid' },
        });
      }

      const healthRes = await fetch(`${srv.baseUrl}/api/health`);
      assert.equal(healthRes.status, 200);
      assert.deepEqual(await healthRes.json(), { status: 'ok', service: 'raas' });
    } finally {
      await srv.close();
    }
  });

  it('10. Concurrent burst enforcement, multi-instance separation, and AuthContext 429 non-fallback behavior', async () => {
    const srv1 = await startRateLimitTestServer();
    const srv2 = await startRateLimitTestServer();
    try {
      const auth1 = await loginAs(srv1.baseUrl, 'token-a');
      // Concurrent Promise.all burst of 25 GET /api/customer/requests/active (cap 20)
      const burstResults = await Promise.all(
        Array.from({ length: 25 }, () =>
          fetch(`${srv1.baseUrl}/api/customer/requests/active`, {
            headers: { Cookie: auth1.cookie },
          }),
        ),
      );
      const okCount = burstResults.filter((r) => r.status === 200).length;
      const limitedCount = burstResults.filter((r) => r.status === 429).length;
      assert.equal(okCount, 20);
      assert.equal(limitedCount, 5);

      // Exhaust authSessionIp on srv1 only; srv2 (separate Cloud Run instance) still serves normally
      for (let i = 0; i < 10; i++) {
        await fetch(`${srv1.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: { Authorization: 'Bearer bad', Origin: TRUSTED_ORIGIN },
        });
      }
      const blockedOnSrv1 = await fetch(`${srv1.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      assert.equal(blockedOnSrv1.status, 429);

      const allowedOnSrv2 = await fetch(`${srv2.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      assert.equal(allowedOnSrv2.status, 200);
    } finally {
      await srv1.close();
      await srv2.close();
    }

    // AuthContext coordinator must NOT fall back to POST /api/auth/session when GET /api/auth/me returns 429
    const userA: SessionSyncFirebaseUser = {
      uid: 'uid-a',
      email: 'cust-a@example.invalid',
      emailVerified: true,
      getIdToken: async () => 'token-a',
    };
    const customerA: CustomerProfile = {
      id: 101,
      email: 'cust-a@example.invalid',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-27T00:00:00.000Z',
      lastLoginAt: '2026-11-27T00:00:00.000Z',
    };

    let currentUser: SessionSyncFirebaseUser | null = userA;
    let authenticatedUid: string | null = null;
    let csrfToken: string | null = null;
    let customer: CustomerProfile | null = null;
    let errorMessage: string | null = null;
    let meCalls = 0;
    let postCalls = 0;
    let return429OnMe = false;

    const coordinator = createCustomerAuthCoordinator({
      acquireBrowserAuthLock: async (task) => task(),
      getCurrentFirebaseUser: () => currentUser,
      getAuthenticatedFirebaseUid: () => authenticatedUid,
      setAuthenticatedFirebaseUid: (uid) => {
        authenticatedUid = uid;
      },
      getCsrfToken: () => csrfToken,
      setCsrfToken: (token) => {
        csrfToken = token;
      },
      setIdToken: () => undefined,
      applySessionSnapshot: (snapshot) => {
        authenticatedUid = snapshot.authenticatedUid;
        csrfToken = snapshot.csrfToken;
        customer = snapshot.customer;
      },
      clearSessionState: () => {
        authenticatedUid = null;
        csrfToken = null;
        customer = null;
      },
      setError: (err) => {
        errorMessage = err;
      },
      signOutFirebase: async () => undefined,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/auth/me')) {
          meCalls += 1;
          if (return429OnMe) {
            return new Response(
              JSON.stringify({
                error: 'تم إرسال طلبات متكررة خلال وقت قصير.',
                code: 'RATE_LIMIT_EXCEEDED',
                retryAfterSeconds: 30,
              }),
              { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '30' } },
            );
          }
          return new Response(
            JSON.stringify({
              customer: customerA,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: 'csrf-a-initial',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/auth/session')) {
          postCalls += 1;
        }
        throw new Error(`Unexpected request: ${url}`);
      },
    });

    await coordinator.syncSessionForFirebaseUser(userA, 'restore');
    assert.equal(authenticatedUid, 'uid-a');
    assert.equal(csrfToken, 'csrf-a-initial');
    assert.equal(meCalls, 1);
    assert.equal(postCalls, 0);

    // Subsequent restore gets 429 on GET /api/auth/me: must NOT trigger POST /api/auth/session and must preserve A's session
    return429OnMe = true;
    await assert.rejects(
      () => coordinator.syncSessionForFirebaseUser(userA, 'restore'),
      (err: unknown) =>
        err instanceof Error && 'status' in err && (err as { status: number }).status === 429,
    );
    assert.equal(meCalls, 2);
    assert.equal(postCalls, 0);
    assert.equal(authenticatedUid, 'uid-a');
    assert.equal(csrfToken, 'csrf-a-initial');
    assert.equal((customer as CustomerProfile | null)?.id, 101);
    assert.ok(errorMessage);
  });

  it('11. authSessionUid blocks valid Firebase POST /api/auth/session before PostgreSQL writes while isolating Customer B', async () => {
    let nowMs = 5_000_000;
    const srv = await startRateLimitTestServer({ now: () => nowMs });
    try {
      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: {
            Authorization: 'Bearer token-a',
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(res.status, 200);
      }
      assert.equal(srv.getUpsertCustomerCalls(), 5);
      assert.equal(srv.getCreateSessionCalls(), 5);

      const blocked = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(blocked.status, 429);
      assert.equal(srv.getUpsertCustomerCalls(), 5);
      assert.equal(srv.getCreateSessionCalls(), 5);

      const allowedB = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-b',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(allowedB.status, 200);
      assert.equal(srv.getUpsertCustomerCalls(), 6);
    } finally {
      await srv.close();
    }
  });

  it('12. bearerUidMe, bearerUidReqWrite, bearerUidReqRead, and bearerUidTestCancel enforce limits BEFORE customer DB lookups', async () => {
    let nowMs = 6_000_000;

    // 1. bearerUidMe (20/1m) across rotating IPs so bearerIp (20) does not mask bearerUidMe
    const srvMe = await startRateLimitTestServer({ now: () => nowMs });
    try {
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${srvMe.baseUrl}/api/auth/me`, {
          headers: {
            Authorization: 'Bearer token-a',
            'X-Forwarded-For': i < 10 ? '198.51.100.1' : '198.51.100.2',
          },
        });
        assert.equal(res.status, 200);
      }
      assert.equal(srvMe.getCustomerByUidCalls(), 20);

      const blockedMe = await fetch(`${srvMe.baseUrl}/api/auth/me`, {
        headers: {
          Authorization: 'Bearer token-a',
          'X-Forwarded-For': '198.51.100.3',
        },
      });
      assert.equal(blockedMe.status, 429);
      assert.equal(srvMe.getCustomerByUidCalls(), 20);
    } finally {
      await srvMe.close();
    }

    // 2. bearerUidReqWrite (5/10m)
    const srvWrite = await startRateLimitTestServer({ now: () => nowMs });
    try {
      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${srvWrite.baseUrl}/api/customer/requests`, {
          method: 'POST',
          headers: {
            Authorization: 'Bearer token-a',
            Origin: TRUSTED_ORIGIN,
            [TEST_MODE_HEADER_NAME]: 'true',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
        });
        assert.equal(res.status, i === 0 ? 201 : 409);
      }
      assert.equal(srvWrite.getCustomerByUidCalls(), 5);

      const blockedWrite = await fetch(`${srvWrite.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(blockedWrite.status, 429);
      assert.equal(srvWrite.getCustomerByUidCalls(), 5);
    } finally {
      await srvWrite.close();
    }

    // 3. bearerUidReqRead (20/1m) across rotating IPs so bearerIp (20) does not mask bearerUidReqRead
    const srvRead = await startRateLimitTestServer({ now: () => nowMs });
    try {
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${srvRead.baseUrl}/api/customer/requests/active`, {
          headers: {
            Authorization: 'Bearer token-a',
            'X-Forwarded-For': i < 10 ? '198.51.100.11' : '198.51.100.12',
          },
        });
        assert.equal(res.status, 200);
      }
      assert.equal(srvRead.getCustomerByUidCalls(), 20);

      const blockedRead = await fetch(`${srvRead.baseUrl}/api/customer/requests/active`, {
        headers: {
          Authorization: 'Bearer token-a',
          'X-Forwarded-For': '198.51.100.13',
        },
      });
      assert.equal(blockedRead.status, 429);
      assert.equal(srvRead.getCustomerByUidCalls(), 20);
    } finally {
      await srvRead.close();
    }

    // 4. bearerUidTestCancel (10/5m) before DB lookup AND before evaluateTestMode
    const srvCancel = await startRateLimitTestServer({ now: () => nowMs });
    try {
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`${srvCancel.baseUrl}/api/test-mode/requests/999/cancel`, {
          method: 'POST',
          headers: {
            Authorization: 'Bearer token-a',
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(res.status, 404);
      }
      assert.equal(srvCancel.getCustomerByUidCalls(), 10);
      assert.equal(srvCancel.getEvaluateTestModeCalls(), 10);

      const blockedCancel = await fetch(`${srvCancel.baseUrl}/api/test-mode/requests/999/cancel`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(blockedCancel.status, 429);
      assert.equal(srvCancel.getCustomerByUidCalls(), 10);
      assert.equal(srvCancel.getEvaluateTestModeCalls(), 10);
    } finally {
      await srvCancel.close();
    }
  });

  it('13. opsPreDbUid blocks valid Firebase Ops requests BEFORE findActiveInternalOperator', async () => {
    let nowMs = 7_000_000;
    const srv = await startRateLimitTestServer({ now: () => nowMs });
    try {
      // Split across two IPs (< opsIp 15 each) to isolate default opsPreDbUid (20/60 per 1m)
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${srv.baseUrl}/api/ops/me`, {
          headers: {
            Authorization: 'Bearer token-ops-db',
            'X-Forwarded-For': i < 10 ? '198.51.100.21' : '198.51.100.22',
          },
        });
        assert.equal(res.status, 200);
      }
      assert.equal(srv.getFindActiveInternalOperatorCalls(), 20);

      const blocked = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: {
          Authorization: 'Bearer token-ops-db',
          'X-Forwarded-For': '198.51.100.23',
        },
      });
      assert.equal(blocked.status, 429);
      assert.equal(srv.getFindActiveInternalOperatorCalls(), 20);
    } finally {
      await srv.close();
    }
  });

  it('14. preDbSid blocks repeated active-cookie requests BEFORE findCustomerSessionByHash', async () => {
    let nowMs = 8_000_000;
    const srv = await startRateLimitTestServer({ now: () => nowMs });
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');
      srv.resetFindSessionByHashCalls();

      // Split 30 active-cookie requests across /auth/me (15 < custMe 20) and /customer/requests/active (15 < custReqRead 20)
      for (let i = 0; i < 15; i++) {
        const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: { Cookie: authA.cookie },
        });
        assert.equal(meRes.status, 200);

        const activeRes = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
          headers: { Cookie: authA.cookie },
        });
        assert.equal(activeRes.status, 200);
      }
      assert.equal(srv.getFindSessionByHashCalls(), 30);

      // 31st active-cookie request on /customer/requests/active hits preDbSid (30) BEFORE DB findSessionByHash
      const blocked = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(blocked.status, 429);
      assert.equal(srv.getFindSessionByHashCalls(), 30);
    } finally {
      await srv.close();
    }
  });

  it('15. Enforces limits on GET /customer/requests/:id, POST /test-mode/requests/:id/cancel, GET /test-mode/status (Dev vs Prod), and unauth POST /auth/logout', async () => {
    let nowMs = 9_000_000;
    const devSrv = await startRateLimitTestServer({
      now: () => nowMs,
      env: makeDevEnv({ NODE_ENV: 'development' }),
    });
    const prodSrv = await startRateLimitTestServer({
      now: () => nowMs,
      env: makeDevEnv({ NODE_ENV: 'production' }),
    });

    try {
      const authA = await loginAs(devSrv.baseUrl, 'token-a');
      const authB = await loginAs(devSrv.baseUrl, 'token-b');

      const createRes = await fetch(`${devSrv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as { activeRequest: { id: number } };

      // A. GET /api/customer/requests/:id enforces custReqRead (20/1m)
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${devSrv.baseUrl}/api/customer/requests/${created.activeRequest.id}`, {
          headers: { Cookie: authA.cookie },
        });
        assert.equal(res.status, 200);
      }
      const blockedGetById = await fetch(
        `${devSrv.baseUrl}/api/customer/requests/${created.activeRequest.id}`,
        { headers: { Cookie: authA.cookie } },
      );
      assert.equal(blockedGetById.status, 429);

      // Customer B on same IP unaffected
      const meB = await fetch(`${devSrv.baseUrl}/api/auth/me`, {
        headers: { Cookie: authB.cookie },
      });
      assert.equal(meB.status, 200);

      // B. POST /api/test-mode/requests/:id/cancel enforces testCancel (10/5m) BEFORE requireDevelopmentTestMode DB check
      const authACancel = await loginAs(devSrv.baseUrl, 'token-a');
      devSrv.resetEvaluateTestModeCalls();
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`${devSrv.baseUrl}/api/test-mode/requests/999/cancel`, {
          method: 'POST',
          headers: {
            Cookie: authACancel.cookie,
            Origin: TRUSTED_ORIGIN,
            [CSRF_HEADER_NAME]: authACancel.csrfToken,
          },
        });
        assert.equal(res.status, 404);
      }
      assert.equal(devSrv.getEvaluateTestModeCalls(), 10);

      const blockedCancel = await fetch(`${devSrv.baseUrl}/api/test-mode/requests/999/cancel`, {
        method: 'POST',
        headers: {
          Cookie: authACancel.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authACancel.csrfToken,
        },
      });
      assert.equal(blockedCancel.status, 429);
      assert.equal(devSrv.getEvaluateTestModeCalls(), 10);

      // C. GET /api/test-mode/status limited by testStatusIp (30/1m) in Development and returns 404 in Production
      devSrv.resetEvaluateTestModeCalls();
      for (let i = 0; i < 30; i++) {
        const res = await fetch(`${devSrv.baseUrl}/api/test-mode/status`);
        assert.equal(res.status, 200);
      }
      assert.equal(devSrv.getEvaluateTestModeCalls(), 30);

      const blockedStatus = await fetch(`${devSrv.baseUrl}/api/test-mode/status`);
      assert.equal(blockedStatus.status, 429);
      assert.equal(devSrv.getEvaluateTestModeCalls(), 30);

      const prodStatus = await fetch(`${prodSrv.baseUrl}/api/test-mode/status`);
      assert.equal(prodStatus.status, 404);
      assert.equal(prodSrv.getEvaluateTestModeCalls(), 0);

      // D. POST /api/auth/logout throttles missing cookie, invalid cookie, bad Origin, and bad CSRF without DB hits
      devSrv.resetRevokeSessionByHashCalls();
      // 4 missing cookie (200), 4 invalid HMAC cookie (200), 4 bad Origin (403), 3 bad CSRF (403) = 15 unauthIp tokens
      for (let i = 0; i < 4; i++) {
        const r = await fetch(`${devSrv.baseUrl}/api/auth/logout`, {
          method: 'POST',
          headers: { Origin: TRUSTED_ORIGIN },
        });
        assert.equal(r.status, 200);
      }
      for (let i = 0; i < 4; i++) {
        const r = await fetch(`${devSrv.baseUrl}/api/auth/logout`, {
          method: 'POST',
          headers: {
            Cookie: `${CUSTOMER_SESSION_COOKIE}=tampered.cookie`,
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(r.status, 200);
      }
      for (let i = 0; i < 4; i++) {
        const r = await fetch(`${devSrv.baseUrl}/api/auth/logout`, {
          method: 'POST',
          headers: {
            Cookie: authA.cookie,
            Origin: 'https://evil.invalid',
            [CSRF_HEADER_NAME]: authA.csrfToken,
          },
        });
        assert.equal(r.status, 403);
      }
      for (let i = 0; i < 3; i++) {
        const r = await fetch(`${devSrv.baseUrl}/api/auth/logout`, {
          method: 'POST',
          headers: {
            Cookie: authA.cookie,
            Origin: TRUSTED_ORIGIN,
            [CSRF_HEADER_NAME]: 'wrong-csrf-token',
          },
        });
        assert.equal(r.status, 403);
      }
      assert.equal(devSrv.getRevokeSessionByHashCalls(), 0);

      const throttledBadLogout = await fetch(`${devSrv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: 'wrong-csrf-token',
        },
      });
      assert.equal(throttledBadLogout.status, 429);
      assert.equal(devSrv.getRevokeSessionByHashCalls(), 0);
    } finally {
      await devSrv.close();
      await prodSrv.close();
    }
  });

  it('16. Groups IPv6 /64 hosts and pure-hex ::ffff:c633:6407 IPv4-mapped addresses across real Express HTTP requests', async () => {
    assert.equal(normalizeClientIp('::ffff:c633:6407'), '198.51.100.7');
    assert.equal(normalizeClientIp('0:0:0:0:0:ffff:c633:6407'), '198.51.100.7');
    assert.equal(normalizeClientIp('[::ffff:C633:6407]:443'), '198.51.100.7');

    const srv = await startRateLimitTestServer();
    try {
      // 15 unauthenticated requests from distinct host addresses in 2001:db8:cafe:1::/64
      for (let i = 0; i < 15; i++) {
        const hexHost = (i + 1).toString(16);
        const res = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: {
            'X-Forwarded-For': `2001:db8:cafe:1:${hexHost}::${hexHost}`,
          },
        });
        assert.equal(res.status, 401);
      }

      // 16th request from another host in the SAME /64 is throttled
      const blockedSamePrefix = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          'X-Forwarded-For': '2001:db8:cafe:1:ffff:abcd::99',
        },
      });
      assert.equal(blockedSamePrefix.status, 429);

      // Request from a DIFFERENT /64 is unaffected
      const differentPrefix = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          'X-Forwarded-For': '2001:db8:cafe:2::1',
        },
      });
      assert.equal(differentPrefix.status, 401);

      // 15 unauthenticated requests via pure-hex ::ffff:c633:6407 exhaust dotted 198.51.100.7 bucket
      for (let i = 0; i < 15; i++) {
        const res = await fetch(`${srv.baseUrl}/api/auth/me`, {
          headers: {
            'X-Forwarded-For': '::ffff:c633:6407',
          },
        });
        assert.equal(res.status, 401);
      }
      const blockedDottedEquiv = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          'X-Forwarded-For': '198.51.100.7',
        },
      });
      assert.equal(blockedDottedEquiv.status, 429);
    } finally {
      await srv.close();
    }
  });

  it('17. AuthContext logout() fails closed on HTTP 429 without clearing session state or signing out Firebase', async () => {
    const userA: SessionSyncFirebaseUser = {
      uid: 'uid-a',
      email: 'cust-a@example.invalid',
      emailVerified: true,
      getIdToken: async () => 'token-a',
    };
    const customerA: CustomerProfile = {
      id: 101,
      email: 'cust-a@example.invalid',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-27T00:00:00.000Z',
      lastLoginAt: '2026-11-27T00:00:00.000Z',
    };

    let authenticatedUid: string | null = null;
    let csrfToken: string | null = null;
    let customer: CustomerProfile | null = null;
    let errorMessage: string | null = null;
    let signOutCalls = 0;
    let clearCalls = 0;

    const coordinator = createCustomerAuthCoordinator({
      acquireBrowserAuthLock: async (task) => task(),
      getCurrentFirebaseUser: () => userA,
      getAuthenticatedFirebaseUid: () => authenticatedUid,
      setAuthenticatedFirebaseUid: (uid) => {
        authenticatedUid = uid;
      },
      getCsrfToken: () => csrfToken,
      setCsrfToken: (token) => {
        csrfToken = token;
      },
      setIdToken: () => undefined,
      applySessionSnapshot: (snapshot) => {
        authenticatedUid = snapshot.authenticatedUid;
        csrfToken = snapshot.csrfToken;
        customer = snapshot.customer;
      },
      clearSessionState: () => {
        clearCalls += 1;
        authenticatedUid = null;
        csrfToken = null;
        customer = null;
      },
      setError: (err) => {
        errorMessage = err;
      },
      signOutFirebase: async () => {
        signOutCalls += 1;
      },
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/auth/session')) {
          return new Response(
            JSON.stringify({
              customer: customerA,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: 'csrf-a-active',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/auth/logout')) {
          return new Response(
            JSON.stringify({
              error: 'تم إرسال طلبات متكررة خلال وقت قصير.',
              code: 'RATE_LIMIT_EXCEEDED',
              retryAfterSeconds: 15,
            }),
            { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '15' } },
          );
        }
        throw new Error(`Unexpected request: ${url}`);
      },
    });

    await coordinator.syncSessionForFirebaseUser(userA, 'create');
    assert.equal(authenticatedUid, 'uid-a');
    assert.equal(csrfToken, 'csrf-a-active');
    assert.equal((customer as CustomerProfile | null)?.id, 101);

    await coordinator.logout();
    assert.equal(signOutCalls, 0);
    assert.equal(clearCalls, 0);
    assert.equal(authenticatedUid, 'uid-a');
    assert.equal(csrfToken, 'csrf-a-active');
    assert.equal((customer as CustomerProfile | null)?.id, 101);
    assert.equal(errorMessage, 'تم إرسال طلبات متكررة خلال وقت قصير.');
  });

  it('18. Default requireCustomerAuth singleton enforces rate limiting without explicit rateLimiters config', async () => {
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p3-singleton-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');

    const extraRouter = express.Router();
    extraRouter.get('/_test/singleton-protected', requireCustomerAuth, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const app = await createApp({
      isProduction: true,
      rootDir: tmpDir,
      extraApiRouter: extraRouter,
    });

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const uniqueIp = '198.51.100.244';
      for (let i = 0; i < 15; i++) {
        const res = await fetch(`${baseUrl}/api/_test/singleton-protected`, {
          headers: { 'X-Forwarded-For': uniqueIp },
        });
        assert.equal(res.status, 401);
      }

      const throttled = await fetch(`${baseUrl}/api/_test/singleton-protected`, {
        headers: { 'X-Forwarded-For': uniqueIp },
      });
      assert.equal(throttled.status, 429);
      assert.equal(throttled.headers.get('cache-control'), 'no-store');
      assert.ok(Number(throttled.headers.get('retry-after')) >= 1);
      assert.equal(((await throttled.json()) as { code: string }).code, 'RATE_LIMIT_EXCEEDED');
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
      if (prevHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevHmr;
      }
    }
  });
});
