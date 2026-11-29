import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { createApp } from '../server.ts';
import { FirebaseAuthVerificationError } from '../src/auth/middleware.ts';
import {
  BoundedTokenBucketLimiter,
  createOpsRateLimiters,
  createPortalRateLimiters,
} from '../src/auth/rateLimit.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
} from '../src/auth/session.ts';
import {
  PROD_DB_NAME,
  REQUIRED_DEV_DB_NAME,
  type TestModeEvaluation,
} from '../src/config/testMode.ts';
import { DuplicateActiveRequestError } from '../src/db/repositories/profileRequestRepo.ts';
import type {
  CustomerRow,
  CustomerSessionRow,
  InternalOperatorRow,
  ProfileRequestRow,
} from '../src/db/schema.ts';
import { createOpsRouter } from '../src/ops/router.ts';
import {
  createPortalRouter,
  EXPECTED_FIREBASE_UID_HEADER,
} from '../src/portal/api/router.ts';
import { FICTIONAL_TEST_BUSINESS_PRESET } from '../src/shared/contracts.ts';

const DEV_ORIGIN = 'https://dev-preview.example.sa';
const PROD_ORIGIN = 'https://raas.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex');

function assertExactNoStore(res: Response, context: string) {
  assert.equal(
    res.headers.get('cache-control'),
    'no-store',
    `Expected exact Cache-Control: no-store on ${context}, got ${String(res.headers.get('cache-control'))}`,
  );
}

function extractCookiePair(setCookies: string[], cookieName: string): string {
  const matched = setCookies.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  return matched.split(';')[0];
}

function makeEnv(mode: 'development' | 'production'): NodeJS.ProcessEnv {
  if (mode === 'production') {
    return {
      NODE_ENV: 'production',
      PORT: '0',
      SQL_HOST: '/cloudsql/prod-instance',
      SQL_DB_NAME: PROD_DB_NAME,
      SQL_USER: 'raas_app',
      SQL_PASSWORD: 'prod-password',
      APP_URL: PROD_ORIGIN,
      SESSION_SECRET: STRONG_HEX_SECRET,
      ENABLE_TEST_MODE: 'false',
      INTERNAL_OPERATOR_EMAILS: 'allow-ops@raas.sa',
    };
  }
  return {
    NODE_ENV: 'development',
    PORT: '0',
    SQL_HOST: '/cloudsql/dev-instance',
    SQL_DB_NAME: REQUIRED_DEV_DB_NAME,
    SQL_USER: 'raas_app',
    SQL_PASSWORD: 'dev-password',
    APP_URL: DEV_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
    ENABLE_TEST_MODE: 'true',
    INTERNAL_OPERATOR_EMAILS: 'allow-ops@raas.sa',
  };
}

interface HarnessOptions {
  mode?: 'development' | 'production';
  testModeEnabled?: boolean;
  failUpsertCustomer?: boolean;
  failCreateSession?: boolean;
  failFindSession?: boolean;
  failRevokeSession?: boolean;
  failFindActiveRequest?: boolean;
  failCreateRequest?: boolean;
  failFindRequestById?: boolean;
  failCancelRequest?: boolean;
  failOperatorLookup?: boolean;
  firebaseErrorOnToken?: string | null;
  portalRateLimiters?: ReturnType<typeof createPortalRateLimiters>;
  opsRateLimiters?: ReturnType<typeof createOpsRateLimiters>;
  mountExtraRoute?: boolean;
}

async function startCacheHarness(options: HarnessOptions = {}) {
  const mode = options.mode ?? 'production';
  const env = makeEnv(mode);
  const origin = mode === 'production' ? PROD_ORIGIN : DEV_ORIGIN;
  const now = new Date('2026-11-28T00:00:00.000Z');

  const customer: CustomerRow = {
    id: 101,
    firebaseUid: 'cust-uid-1',
    email: 'customer@example.invalid',
    displayName: 'عميل الاختبار',
    photoUrl: null,
    locale: 'ar-SA',
    createdAt: now,
    updatedAt: now,
    lastLoginAt: now,
  };

  const dbOperator: InternalOperatorRow = {
    id: 7,
    firebaseUid: 'ops-uid-1',
    email: 'db-ops@raas.sa',
    role: 'admin',
    isActive: true,
    createdAt: now,
    updatedAt: now,
  };

  const sessions = new Map<string, CustomerSessionRow>();
  const requests: ProfileRequestRow[] = [];
  let nextSessionId = 1;
  let nextRequestId = 1;

  const verifyBearer = async (authHeader: string | undefined): Promise<DecodedIdToken | null> => {
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return null;
    }
    const token = authHeader.slice('Bearer '.length).trim();
    if (options.firebaseErrorOnToken && token === options.firebaseErrorOnToken) {
      throw new FirebaseAuthVerificationError(
        'AUTH_VERIFICATION_UNAVAILABLE',
        503,
        'Auth unavailable',
      );
    }
    if (token === 'token-customer') {
      return {
        uid: customer.firebaseUid,
        email: customer.email,
        email_verified: true,
        name: customer.displayName,
      } as unknown as DecodedIdToken;
    }
    if (token === 'token-unverified') {
      return {
        uid: customer.firebaseUid,
        email: customer.email,
        email_verified: false,
      } as unknown as DecodedIdToken;
    }
    if (token === 'token-ops-db') {
      return {
        uid: dbOperator.firebaseUid,
        email: dbOperator.email,
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    if (token === 'token-ops-forbidden') {
      return {
        uid: 'non-ops-uid',
        email: 'outsider@example.invalid',
        email_verified: true,
      } as unknown as DecodedIdToken;
    }
    return null;
  };

  const testEval: TestModeEvaluation =
    mode === 'development' && (options.testModeEnabled ?? true)
      ? {
          enabled: true,
          nodeEnv: 'development',
          configuredDbName: REQUIRED_DEV_DB_NAME,
          actualDbName: REQUIRED_DEV_DB_NAME,
          flagEnabled: true,
          reasonCode: 'ENABLED',
        }
      : {
          enabled: false,
          nodeEnv: mode,
          configuredDbName: mode === 'production' ? PROD_DB_NAME : REQUIRED_DEV_DB_NAME,
          actualDbName: mode === 'production' ? PROD_DB_NAME : REQUIRED_DEV_DB_NAME,
          flagEnabled: false,
          reasonCode: mode === 'production' ? 'INVALID_NODE_ENV' : 'TEST_MODE_FLAG_DISABLED',
        };

  const flags = {
    failUpsertCustomer: options.failUpsertCustomer ?? false,
    failCreateSession: options.failCreateSession ?? false,
    failFindSession: options.failFindSession ?? false,
    failRevokeSession: options.failRevokeSession ?? false,
    failFindActiveRequest: options.failFindActiveRequest ?? false,
    failCreateRequest: options.failCreateRequest ?? false,
    failFindRequestById: options.failFindRequestById ?? false,
    failCancelRequest: options.failCancelRequest ?? false,
    failOperatorLookup: options.failOperatorLookup ?? false,
  };

  const portalRouter = createPortalRouter({
    getEnv: () => env,
    rateLimiters: options.portalRateLimiters ?? createPortalRateLimiters(),
    evaluateTestMode: async () => testEval,
    verifyBearerToken: verifyBearer,
    getCustomerByUid: async (uid) => (uid === customer.firebaseUid ? customer : null),
    upsertCustomerFromAuth: async () => {
      if (flags.failUpsertCustomer) {
        throw new Error('Unexpected upsert failure');
      }
      return { customer, isNewCustomer: false };
    },
    getActiveRequestForCustomer: async (customerId) => {
      if (flags.failFindActiveRequest) {
        throw new Error('Active request query failed');
      }
      return (
        requests.find((r) => r.customerId === customerId && r.status !== 'cancelled') ?? null
      );
    },
    createCustomerProfileRequest: async (input) => {
      if (flags.failCreateRequest) {
        throw new Error('Insert failed');
      }
      if (requests.some((r) => r.customerId === input.customerId && r.status !== 'cancelled')) {
        throw new DuplicateActiveRequestError();
      }
      const ts = new Date();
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
        createdAt: ts,
        updatedAt: ts,
      };
      requests.push(row);
      return row;
    },
    getProfileRequestByIdForCustomer: async (requestId, customerId) => {
      if (flags.failFindRequestById) {
        throw new Error('Lookup by ID failed');
      }
      return requests.find((r) => r.id === requestId && r.customerId === customerId) ?? null;
    },
    cancelCustomerProfileRequest: async (requestId, customerId) => {
      if (flags.failCancelRequest) {
        throw new Error('Cancel failed');
      }
      const target = requests.find(
        (r) => r.id === requestId && r.customerId === customerId && r.status !== 'cancelled',
      );
      if (!target) return null;
      target.status = 'cancelled';
      target.updatedAt = new Date();
      return target;
    },
    createCustomerSession: async (input) => {
      if (flags.failCreateSession) {
        throw new Error('DB insert failed');
      }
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
      if (flags.failFindSession) {
        throw new Error('DB session lookup failed');
      }
      return sessions.get(sidHash) ?? null;
    },
    revokeCustomerSessionByHash: async (sidHash, customerId) => {
      if (flags.failRevokeSession) {
        throw new Error('DB session revoke failed');
      }
      const row = sessions.get(sidHash);
      if (!row || row.customerId !== customerId || row.revokedAt !== null) {
        return false;
      }
      row.revokedAt = new Date();
      return true;
    },
    maintainCustomerSessions: async () => ({
      deletedExpiredCount: 0,
      deletedOldRevokedCount: 0,
      revokedExcessActiveCount: 0,
      remainingActiveCount: sessions.size,
    }),
  });

  const opsRouter = createOpsRouter({
    getEnv: () => env,
    rateLimiters: options.opsRateLimiters ?? createOpsRateLimiters(),
    verifyBearerToken: verifyBearer,
    findActiveInternalOperator: async (uid) => {
      if (flags.failOperatorLookup) {
        throw new Error('DB operator lookup failed');
      }
      return uid === dbOperator.firebaseUid ? dbOperator : null;
    },
  });

  const extraApiRouter = options.mountExtraRoute
    ? (() => {
        const r = express.Router();
        r.get('/custom-probe', (_req, res) => res.json({ custom: true }));
        return r;
      })()
    : undefined;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p5-cache-'));
  fs.mkdirSync(path.join(tmpDir, 'dist', 'assets'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, 'dist', 'index.html'),
    '<!doctype html><html><body>RaaS SPA</body></html>',
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, 'dist', 'assets', 'index-test123.js'),
    'console.log("raas bundle");',
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, 'dist', 'assets', 'index-test123.css'),
    'body { margin: 0; }',
    'utf8',
  );

  const app = await createApp({
    isProduction: mode === 'production',
    rootDir: tmpDir,
    portalRouter,
    opsRouter,
    extraApiRouter,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    origin,
    sessions,
    requests,
    flags,
    portalRouter,
    opsRouter,
    close: async () => {
      const viteServer = app.locals.viteServer as { close?: () => Promise<void> } | undefined;
      if (viteServer?.close) {
        await viteServer.close();
      }
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

async function loginCookie(baseUrl: string, origin: string) {
  const res = await fetch(`${baseUrl}/api/auth/session`, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer token-customer',
      Origin: origin,
    },
  });
  assert.equal(res.status, 200);
  assertExactNoStore(res, 'POST /api/auth/session 200');
  const cookie = extractCookiePair(res.headers.getSetCookie(), CUSTOMER_SESSION_COOKIE);
  const body = (await res.json()) as { csrfToken: string };
  return { cookie, csrfToken: body.csrfToken };
}

describe('Phase 5 — API Cache-Control: no-store Hardening', () => {
  it('1. POST /api/auth/session returns exact Cache-Control: no-store across 200 and 401/403/429/500/503 responses', async () => {
    const srv = await startCacheHarness({ firebaseErrorOnToken: 'token-503' });
    try {
      // 200 OK
      const okRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: srv.origin },
      });
      assert.equal(okRes.status, 200);
      assertExactNoStore(okRes, 'POST /api/auth/session 200');

      // 403 ORIGIN_MISMATCH
      const originErr = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: 'https://evil.example' },
      });
      assert.equal(originErr.status, 403);
      assertExactNoStore(originErr, 'POST /api/auth/session 403 ORIGIN_MISMATCH');

      // 401 INVALID_ID_TOKEN & EMAIL_NOT_VERIFIED
      const invalidTok = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer invalid', Origin: srv.origin },
      });
      assert.equal(invalidTok.status, 401);
      assertExactNoStore(invalidTok, 'POST /api/auth/session 401 INVALID_ID_TOKEN');

      const unverified = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-unverified', Origin: srv.origin },
      });
      assert.equal(unverified.status, 401);
      assertExactNoStore(unverified, 'POST /api/auth/session 401 EMAIL_NOT_VERIFIED');

      // 503 AUTH_VERIFICATION_UNAVAILABLE
      const auth503 = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-503', Origin: srv.origin },
      });
      assert.equal(auth503.status, 503);
      assertExactNoStore(auth503, 'POST /api/auth/session 503 AUTH_VERIFICATION_UNAVAILABLE');
    } finally {
      await srv.close();
    }

    // 503 SESSION_PERSIST_FAILED
    const srv503 = await startCacheHarness({ failCreateSession: true });
    try {
      const res503 = await fetch(`${srv503.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: srv503.origin },
      });
      assert.equal(res503.status, 503);
      assertExactNoStore(res503, 'POST /api/auth/session 503 SESSION_PERSIST_FAILED');
    } finally {
      await srv503.close();
    }

    // 503 SESSION_PERSIST_FAILED on customer upsert DB failure (L-3)
    const srvUpsert503 = await startCacheHarness({ failUpsertCustomer: true });
    try {
      const res503 = await fetch(`${srvUpsert503.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: srvUpsert503.origin },
      });
      assert.equal(res503.status, 503);
      assertExactNoStore(res503, 'POST /api/auth/session 503 upsert failure');
    } finally {
      await srvUpsert503.close();
    }

    // 429 RATE_LIMIT_EXCEEDED
    const limiters = createPortalRateLimiters();
    limiters.authSessionIp = new BoundedTokenBucketLimiter({
      name: 'testAuthSessionIp',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });
    const srv429 = await startCacheHarness({ portalRateLimiters: limiters });
    try {
      const first = await fetch(`${srv429.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: srv429.origin },
      });
      assert.equal(first.status, 200);
      const blocked = await fetch(`${srv429.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-customer', Origin: srv429.origin },
      });
      assert.equal(blocked.status, 429);
      assertExactNoStore(blocked, 'POST /api/auth/session 429');
    } finally {
      await srv429.close();
    }
  });

  it('2. GET /api/auth/me returns exact Cache-Control: no-store across 200, identity mismatch, auth failures, 500, and 503', async () => {
    const srv = await startCacheHarness();
    try {
      // Unauthenticated 401
      const unauth = await fetch(`${srv.baseUrl}/api/auth/me`);
      assert.equal(unauth.status, 401);
      assertExactNoStore(unauth, 'GET /api/auth/me 401 UNAUTHENTICATED');

      // Login & 200 OK
      const auth = await loginCookie(srv.baseUrl, srv.origin);
      const ok = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(ok.status, 200);
      assertExactNoStore(ok, 'GET /api/auth/me 200');

      // 401 SESSION_IDENTITY_MISMATCH
      const mismatch = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          Cookie: auth.cookie,
          [EXPECTED_FIREBASE_UID_HEADER]: 'other-uid',
        },
      });
      assert.equal(mismatch.status, 401);
      assertExactNoStore(mismatch, 'GET /api/auth/me 401 SESSION_IDENTITY_MISMATCH');

      // 401 SESSION_REVOKED
      for (const row of srv.sessions.values()) {
        row.revokedAt = new Date();
      }
      const revoked = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(revoked.status, 401);
      assertExactNoStore(revoked, 'GET /api/auth/me 401 SESSION_REVOKED');
    } finally {
      await srv.close();
    }

    // 503 SESSION_VERIFICATION_UNAVAILABLE
    const srv503 = await startCacheHarness({ failFindSession: true });
    try {
      const auth = await loginCookie(srv503.baseUrl, srv503.origin);
      const res503 = await fetch(`${srv503.baseUrl}/api/auth/me`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(res503.status, 503);
      assertExactNoStore(res503, 'GET /api/auth/me 503 SESSION_VERIFICATION_UNAVAILABLE');
    } finally {
      await srv503.close();
    }

    // 500 PROFILE_FETCH_FAILED
    const srv500 = await startCacheHarness();
    try {
      const auth = await loginCookie(srv500.baseUrl, srv500.origin);
      srv500.flags.failFindActiveRequest = true;
      const res500 = await fetch(`${srv500.baseUrl}/api/auth/me`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(res500.status, 500);
      assertExactNoStore(res500, 'GET /api/auth/me 500 PROFILE_FETCH_FAILED');
    } finally {
      await srv500.close();
    }
  });

  it('3. POST /api/auth/logout returns exact Cache-Control: no-store across 200, Origin/CSRF 403, 429, and 503', async () => {
    const limiters = createPortalRateLimiters();
    limiters.logoutSid = new BoundedTokenBucketLimiter({
      name: 'testLogoutSid',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });
    const srv = await startCacheHarness({ portalRateLimiters: limiters });
    try {
      const auth = await loginCookie(srv.baseUrl, srv.origin);

      // 403 ORIGIN_MISMATCH
      const badOrigin = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: 'https://evil.example',
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(badOrigin.status, 403);
      assertExactNoStore(badOrigin, 'POST /api/auth/logout 403 ORIGIN_MISMATCH');

      // 403 CSRF_TOKEN_INVALID
      const badCsrf = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: 'wrong-csrf',
        },
      });
      assert.equal(badCsrf.status, 403);
      assertExactNoStore(badCsrf, 'POST /api/auth/logout 403 CSRF_TOKEN_INVALID');

      // 200 OK (authenticated revoke)
      const ok = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(ok.status, 200);
      assertExactNoStore(ok, 'POST /api/auth/logout 200 authenticated');

      // 429 RATE_LIMIT_EXCEEDED
      const throttled = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(throttled.status, 429);
      assertExactNoStore(throttled, 'POST /api/auth/logout 429');

      // 200 OK (no cookie fallback)
      const noCookie = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { Origin: srv.origin },
      });
      assert.equal(noCookie.status, 200);
      assertExactNoStore(noCookie, 'POST /api/auth/logout 200 no-cookie');
    } finally {
      await srv.close();
    }

    // 503 SESSION_REVOCATION_FAILED
    const srv503 = await startCacheHarness({ failRevokeSession: true });
    try {
      const auth = await loginCookie(srv503.baseUrl, srv503.origin);
      const res503 = await fetch(`${srv503.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv503.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(res503.status, 503);
      assertExactNoStore(res503, 'POST /api/auth/logout 503 SESSION_REVOCATION_FAILED');
    } finally {
      await srv503.close();
    }
  });

  it('4. Customer request endpoints enforce exact Cache-Control: no-store across 200/201 and 400/401/403/404/409/503 responses', async () => {
    const srv = await startCacheHarness();
    try {
      // Unauthenticated 401
      const unauthActive = await fetch(`${srv.baseUrl}/api/customer/requests/active`);
      assert.equal(unauthActive.status, 401);
      assertExactNoStore(unauthActive, 'GET /api/customer/requests/active 401');

      const unauthById = await fetch(`${srv.baseUrl}/api/customer/requests/1`);
      assert.equal(unauthById.status, 401);
      assertExactNoStore(unauthById, 'GET /api/customer/requests/:id 401');

      const unauthCreate = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: { Origin: srv.origin, 'Content-Type': 'application/json' },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(unauthCreate.status, 401);
      assertExactNoStore(unauthCreate, 'POST /api/customer/requests 401');

      const auth = await loginCookie(srv.baseUrl, srv.origin);

      // 403 Origin / CSRF on POST /api/customer/requests
      const originErr = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: 'https://evil.example',
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(originErr.status, 403);
      assertExactNoStore(originErr, 'POST /api/customer/requests 403 ORIGIN_MISMATCH');

      const csrfErr = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: 'bad-csrf',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(csrfErr.status, 403);
      assertExactNoStore(csrfErr, 'POST /api/customer/requests 403 CSRF_TOKEN_INVALID');

      // 400 VALIDATION_ERROR
      const badBody = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ businessName: '' }),
      });
      assert.equal(badBody.status, 400);
      assertExactNoStore(badBody, 'POST /api/customer/requests 400 VALIDATION_ERROR');

      // 201 Created
      const createdRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(createdRes.status, 201);
      assertExactNoStore(createdRes, 'POST /api/customer/requests 201');
      const created = (await createdRes.json()) as { activeRequest: { id: number } };

      // 409 DUPLICATE_ACTIVE_REQUEST
      const dupRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(dupRes.status, 409);
      assertExactNoStore(dupRes, 'POST /api/customer/requests 409');

      // 200 GET active & by id
      const activeOk = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(activeOk.status, 200);
      assertExactNoStore(activeOk, 'GET /api/customer/requests/active 200');

      const byIdOk = await fetch(
        `${srv.baseUrl}/api/customer/requests/${created.activeRequest.id}`,
        { headers: { Cookie: auth.cookie } },
      );
      assert.equal(byIdOk.status, 200);
      assertExactNoStore(byIdOk, 'GET /api/customer/requests/:id 200');

      // 400 INVALID_REQUEST_ID & 404 REQUEST_NOT_FOUND
      const badId = await fetch(`${srv.baseUrl}/api/customer/requests/abc`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(badId.status, 400);
      assertExactNoStore(badId, 'GET /api/customer/requests/:id 400');

      const notFound = await fetch(`${srv.baseUrl}/api/customer/requests/99999`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(notFound.status, 404);
      assertExactNoStore(notFound, 'GET /api/customer/requests/:id 404');
    } finally {
      await srv.close();
    }

    // 503 failures across customer endpoints
    const srv503 = await startCacheHarness();
    try {
      const auth = await loginCookie(srv503.baseUrl, srv503.origin);
      srv503.flags.failFindActiveRequest = true;
      srv503.flags.failCreateRequest = true;
      srv503.flags.failFindRequestById = true;
      const rActive503 = await fetch(`${srv503.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(rActive503.status, 503);
      assertExactNoStore(rActive503, 'GET /api/customer/requests/active 503');

      const rCreate503 = await fetch(`${srv503.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: srv503.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(rCreate503.status, 503);
      assertExactNoStore(rCreate503, 'POST /api/customer/requests 503');

      const rById503 = await fetch(`${srv503.baseUrl}/api/customer/requests/1`, {
        headers: { Cookie: auth.cookie },
      });
      assert.equal(rById503.status, 503);
      assertExactNoStore(rById503, 'GET /api/customer/requests/:id 503');
    } finally {
      await srv503.close();
    }
  });

  it('5. GET /api/ops/me returns exact Cache-Control: no-store across 200 and 401/403/429/503 responses', async () => {
    const opsLimiters = createOpsRateLimiters();
    opsLimiters.opsOperator = new BoundedTokenBucketLimiter({
      name: 'testOpsOperator',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });
    const srv = await startCacheHarness({ opsRateLimiters: opsLimiters });
    try {
      // 401 OPS_UNAUTHENTICATED
      const unauth = await fetch(`${srv.baseUrl}/api/ops/me`);
      assert.equal(unauth.status, 401);
      assertExactNoStore(unauth, 'GET /api/ops/me 401');

      // 403 OPS_FORBIDDEN
      const forbidden = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-forbidden' },
      });
      assert.equal(forbidden.status, 403);
      assertExactNoStore(forbidden, 'GET /api/ops/me 403');

      // 200 OK
      const ok = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(ok.status, 200);
      assertExactNoStore(ok, 'GET /api/ops/me 200');

      // 429 RATE_LIMIT_EXCEEDED
      const blocked = await fetch(`${srv.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(blocked.status, 429);
      assertExactNoStore(blocked, 'GET /api/ops/me 429');
    } finally {
      await srv.close();
    }

    // 503 OPS_AUTH_UNAVAILABLE
    const srv503 = await startCacheHarness({ failOperatorLookup: true });
    try {
      const res503 = await fetch(`${srv503.baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer token-ops-db' },
      });
      assert.equal(res503.status, 503);
      assertExactNoStore(res503, 'GET /api/ops/me 503');
    } finally {
      await srv503.close();
    }
  });

  it('6. Test Mode endpoints enforce Cache-Control: no-store in both Development and Production', async () => {
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';

    // Development enabled
    const devSrv = await startCacheHarness({ mode: 'development', testModeEnabled: true });
    try {
      const statusRes = await fetch(`${devSrv.baseUrl}/api/test-mode/status`);
      assert.equal(statusRes.status, 200);
      assertExactNoStore(statusRes, 'Dev GET /api/test-mode/status 200');

      const auth = await loginCookie(devSrv.baseUrl, devSrv.origin);
      const createRes = await fetch(`${devSrv.baseUrl}/api/test-mode/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: devSrv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(createRes.status, 201);
      assertExactNoStore(createRes, 'Dev POST /api/test-mode/requests 201');
      const created = (await createRes.json()) as { activeRequest: { id: number } };

      const badCancelId = await fetch(`${devSrv.baseUrl}/api/test-mode/requests/bad-id/cancel`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: devSrv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(badCancelId.status, 400);
      assertExactNoStore(badCancelId, 'Dev POST /api/test-mode/requests/:id/cancel 400');

      const missingCancel = await fetch(`${devSrv.baseUrl}/api/test-mode/requests/99999/cancel`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: devSrv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(missingCancel.status, 404);
      assertExactNoStore(missingCancel, 'Dev POST /api/test-mode/requests/:id/cancel 404');

      const cancelOk = await fetch(
        `${devSrv.baseUrl}/api/test-mode/requests/${created.activeRequest.id}/cancel`,
        {
          method: 'POST',
          headers: {
            Cookie: auth.cookie,
            Origin: devSrv.origin,
            [CSRF_HEADER_NAME]: auth.csrfToken,
          },
        },
      );
      assert.equal(cancelOk.status, 200);
      assertExactNoStore(cancelOk, 'Dev POST /api/test-mode/requests/:id/cancel 200');
    } finally {
      await devSrv.close();
      if (prevHmr === undefined) delete process.env.DISABLE_HMR;
      else process.env.DISABLE_HMR = prevHmr;
    }

    // Development cancel 503
    process.env.DISABLE_HMR = 'true';
    const devSrv503 = await startCacheHarness({
      mode: 'development',
      testModeEnabled: true,
      failCancelRequest: true,
    });
    try {
      const auth = await loginCookie(devSrv503.baseUrl, devSrv503.origin);
      const cancel503 = await fetch(`${devSrv503.baseUrl}/api/test-mode/requests/1/cancel`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: devSrv503.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(cancel503.status, 503);
      assertExactNoStore(cancel503, 'Dev POST /api/test-mode/requests/:id/cancel 503');
    } finally {
      await devSrv503.close();
      if (prevHmr === undefined) delete process.env.DISABLE_HMR;
      else process.env.DISABLE_HMR = prevHmr;
    }

    // Production disabled
    const prodSrv = await startCacheHarness({ mode: 'production', testModeEnabled: false });
    try {
      const prodStatus = await fetch(`${prodSrv.baseUrl}/api/test-mode/status`);
      assert.equal(prodStatus.status, 404);
      assertExactNoStore(prodStatus, 'Prod GET /api/test-mode/status 404');

      const auth = await loginCookie(prodSrv.baseUrl, prodSrv.origin);
      const prodCreate = await fetch(`${prodSrv.baseUrl}/api/test-mode/requests`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: prodSrv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(prodCreate.status, 403);
      assertExactNoStore(prodCreate, 'Prod POST /api/test-mode/requests 403');

      const prodCancel = await fetch(`${prodSrv.baseUrl}/api/test-mode/requests/1/cancel`, {
        method: 'POST',
        headers: {
          Cookie: auth.cookie,
          Origin: prodSrv.origin,
          [CSRF_HEADER_NAME]: auth.csrfToken,
        },
      });
      assert.equal(prodCancel.status, 403);
      assertExactNoStore(prodCancel, 'Prod POST /api/test-mode/requests/:id/cancel 403');
    } finally {
      await prodSrv.close();
    }
  });

  it('7. Health check, extra API router, unknown /api/* catch-all 404, and independently mounted routers all enforce Cache-Control: no-store', async () => {
    const srv = await startCacheHarness({ mode: 'production', mountExtraRoute: true });
    try {
      const health = await fetch(`${srv.baseUrl}/api/health`);
      assert.equal(health.status, 200);
      assertExactNoStore(health, 'GET /api/health');

      const custom = await fetch(`${srv.baseUrl}/api/custom-probe`);
      assert.equal(custom.status, 200);
      assertExactNoStore(custom, 'GET /api/custom-probe (extraApiRouter)');

      const unknownGet = await fetch(`${srv.baseUrl}/api/does-not-exist`);
      assert.equal(unknownGet.status, 404);
      assertExactNoStore(unknownGet, 'GET /api/does-not-exist 404');

      const unknownPost = await fetch(`${srv.baseUrl}/api/does-not-exist`, { method: 'POST' });
      assert.equal(unknownPost.status, 404);
      assertExactNoStore(unknownPost, 'POST /api/does-not-exist 404');

      // Standalone mounting without createApp() still enforces router-level Cache-Control: no-store
      const standaloneApp = express();
      standaloneApp.use('/standalone-portal', srv.portalRouter);
      standaloneApp.use('/standalone-ops', srv.opsRouter);
      const standaloneServer = await new Promise<ReturnType<typeof standaloneApp.listen>>((r) => {
        const s = standaloneApp.listen(0, '127.0.0.1', () => r(s));
      });
      try {
        const sAddr = standaloneServer.address();
        assert.ok(sAddr && typeof sAddr === 'object');
        const sBase = `http://127.0.0.1:${sAddr.port}`;

        const portal401 = await fetch(`${sBase}/standalone-portal/auth/me`);
        assert.equal(portal401.status, 401);
        assertExactNoStore(portal401, 'Standalone portal /auth/me 401');

        const portalSession = await fetch(`${sBase}/standalone-portal/auth/session`, {
          method: 'POST',
          headers: { Authorization: 'Bearer token-customer', Origin: srv.origin },
        });
        assert.equal(portalSession.status, 200);
        assertExactNoStore(portalSession, 'Standalone portal /auth/session 200');

        const ops401 = await fetch(`${sBase}/standalone-ops/me`);
        assert.equal(ops401.status, 401);
        assertExactNoStore(ops401, 'Standalone ops /me 401');

        const ops200 = await fetch(`${sBase}/standalone-ops/me`, {
          headers: { Authorization: 'Bearer token-ops-db' },
        });
        assert.equal(ops200.status, 200);
        assertExactNoStore(ops200, 'Standalone ops /me 200');
      } finally {
        await new Promise<void>((resolve, reject) => {
          standaloneServer.close((err) => (err ? reject(err) : resolve()));
        });
      }
    } finally {
      await srv.close();
    }
  });

  it('8. Production static assets and SPA HTML do not receive no-store, and Vite dev middleware retains no-cache', async () => {
    const prodSrv = await startCacheHarness({ mode: 'production' });
    try {
      for (const assetPath of ['/assets/index-test123.js', '/assets/index-test123.css']) {
        const res = await fetch(`${prodSrv.baseUrl}${assetPath}`);
        assert.equal(res.status, 200);
        const cc = res.headers.get('cache-control') ?? '';
        assert.equal(cc.includes('no-store'), false, `Static asset ${assetPath} must not be no-store`);
        assert.equal(cc, 'public, max-age=0');
        assert.ok(res.headers.get('etag'));
      }

      for (const htmlPath of ['/', '/portal']) {
        const res = await fetch(`${prodSrv.baseUrl}${htmlPath}`);
        assert.equal(res.status, 200);
        assert.match(res.headers.get('content-type') ?? '', /text\/html/i);
        const cc = res.headers.get('cache-control') ?? '';
        assert.equal(cc.includes('no-store'), false, `SPA HTML ${htmlPath} must not be no-store`);
        assert.equal(cc, 'public, max-age=0');
        assert.ok(res.headers.get('etag'));
      }
    } finally {
      await prodSrv.close();
    }

    // Development Vite middleware check
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';
    const devSrv = await startCacheHarness({ mode: 'development', testModeEnabled: true });
    try {
      const devHtml = await fetch(`${devSrv.baseUrl}/`);
      assert.equal(devHtml.status, 200);
      assert.equal(devHtml.headers.get('cache-control'), 'no-cache');

      const devModule = await fetch(`${devSrv.baseUrl}/src/main.tsx`);
      assert.equal(devModule.status, 200);
      assert.equal(devModule.headers.get('cache-control'), 'no-cache');

      const devApiHealth = await fetch(`${devSrv.baseUrl}/api/health`);
      assert.equal(devApiHealth.status, 200);
      assertExactNoStore(devApiHealth, 'Dev GET /api/health');

      const devUnknown = await fetch(`${devSrv.baseUrl}/api/nonexistent`);
      assert.equal(devUnknown.status, 404);
      assertExactNoStore(devUnknown, 'Dev GET /api/nonexistent 404');
    } finally {
      await devSrv.close();
      if (prevHmr === undefined) delete process.env.DISABLE_HMR;
      else process.env.DISABLE_HMR = prevHmr;
    }
  });
});
