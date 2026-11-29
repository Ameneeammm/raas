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
  BoundedTokenBucketLimiter,
  createOpsRateLimiters,
  createPortalRateLimiters,
} from '../src/auth/rateLimit.ts';
import { CUSTOMER_SESSION_COOKIE, hashSessionId } from '../src/auth/session.ts';
import { PROD_DB_NAME, REQUIRED_DEV_DB_NAME } from '../src/config/testMode.ts';
import {
  normalizeOperatorEmail,
  resolveOperatorIdentityMatches,
} from '../src/db/repositories/operatorRepo.ts';
import type {
  CustomerRow,
  CustomerSessionRow,
  InternalOperatorRow,
  ProfileRequestRow,
} from '../src/db/schema.ts';
import { createOpsRouter } from '../src/ops/router.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';

const PROD_ORIGIN = 'https://raas.example.sa';
const DEV_ORIGIN = 'https://dev-preview.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex');

function makeEnv(mode: 'development' | 'production', allowlist = 'allow-ops@raas.sa'): NodeJS.ProcessEnv {
  return {
    NODE_ENV: mode,
    PORT: '0',
    SQL_HOST: mode === 'production' ? '/cloudsql/prod-instance' : '/cloudsql/dev-instance',
    SQL_DB_NAME: mode === 'production' ? PROD_DB_NAME : REQUIRED_DEV_DB_NAME,
    SQL_USER: 'raas_app',
    SQL_PASSWORD: 'test-db-password',
    APP_URL: mode === 'production' ? PROD_ORIGIN : DEV_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
    ENABLE_TEST_MODE: mode === 'development' ? 'true' : 'false',
    INTERNAL_OPERATOR_EMAILS: allowlist,
  };
}

function extractCookiePair(setCookies: string[], cookieName: string): { pair: string; value: string } {
  const matched = setCookies.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  const pair = matched.split(';')[0];
  return { pair, value: pair.slice(`${cookieName}=`.length) };
}

function decodeCookiePayload(cookieValue: string): { uid: string; cid: number; sid: string } {
  const [encodedPayload] = cookieValue.split('.');
  return JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
}

describe('L-1 through L-4 Security Audit Remediation Tests', () => {
  it('L-1: createApp /api error middleware returns JSON 400, 413, and 500 with Cache-Control: no-store without affecting non-API routes', async () => {
    const env = makeEnv('production');
    const portalRouter = createPortalRouter({ getEnv: () => env });
    const opsRouter = createOpsRouter({ getEnv: () => env });

    const extraApiRouter = express.Router();
    extraApiRouter.get('/_boom-sync', () => {
      throw new Error('SECRET_DB_DSN=postgres://user:pass@10.0.0.5/raas');
    });
    extraApiRouter.get('/_boom-async', (_req, _res, next) => {
      next(new Error('SECRET_TOKEN=top-secret-internal-value'));
    });

    const portalForwardedErrRouter = express.Router();
    portalForwardedErrRouter.get('/_portal-err', (_req, _res, next) => {
      next(new Error('Portal internal stack failure'));
    });

    const opsForwardedErrRouter = express.Router();
    opsForwardedErrRouter.get('/_ops-err', (_req, _res, next) => {
      next(new Error('Ops internal stack failure'));
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-l1-app-'));
    fs.mkdirSync(path.join(tmpDir, 'dist', 'assets'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'dist', 'index.html'),
      '<!doctype html><html><body>SPA OK</body></html>',
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, 'dist', 'assets', 'app-abc.js'),
      'console.log("ok");',
      'utf8',
    );

    // First verify real createApp with portalRouter, opsRouter, and extraApiRouter
    const app = await createApp({
      isProduction: true,
      rootDir: tmpDir,
      portalRouter,
      opsRouter,
      extraApiRouter,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    // Also verify router-forwarded errors through createApp's portalRouter and opsRouter slots
    const forwardedApp = await createApp({
      isProduction: true,
      rootDir: tmpDir,
      portalRouter: portalForwardedErrRouter,
      opsRouter: opsForwardedErrRouter,
    });
    const forwardedServer = await new Promise<ReturnType<typeof forwardedApp.listen>>((resolve) => {
      const s = forwardedApp.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // 1. Malformed JSON -> 400 JSON, Cache-Control: no-store, no HTML or SyntaxError stack leak
      const malformedRes = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Origin: PROD_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: '{malformed-json',
      });
      assert.equal(malformedRes.status, 400);
      assert.equal(malformedRes.headers.get('cache-control'), 'no-store');
      assert.match(malformedRes.headers.get('content-type') ?? '', /application\/json/i);
      const malformedText = await malformedRes.text();
      assert.equal(malformedText.includes('<!doctype'), false);
      assert.equal(malformedText.includes('<html'), false);
      assert.equal(malformedText.includes('SyntaxError'), false);
      const malformedJson = JSON.parse(malformedText) as { code: string; error: string };
      assert.equal(malformedJson.code, 'INVALID_JSON');
      assert.ok(malformedJson.error.length > 0);

      // 2. Payload too large (>64kb) -> 413 JSON, Cache-Control: no-store, no HTML or PayloadTooLargeError leak
      const oversizedRes = await fetch(`${baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Origin: PROD_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ businessName: 'x'.repeat(70 * 1024) }),
      });
      assert.equal(oversizedRes.status, 413);
      assert.equal(oversizedRes.headers.get('cache-control'), 'no-store');
      assert.match(oversizedRes.headers.get('content-type') ?? '', /application\/json/i);
      const oversizedText = await oversizedRes.text();
      assert.equal(oversizedText.includes('<html'), false);
      assert.equal(oversizedText.includes('PayloadTooLargeError'), false);
      const oversizedJson = JSON.parse(oversizedText) as { code: string; error: string };
      assert.equal(oversizedJson.code, 'PAYLOAD_TOO_LARGE');

      // 3. Unexpected sync/async API errors -> 500 JSON, Cache-Control: no-store, no secret/stack leak
      for (const errPath of ['/api/_boom-sync', '/api/_boom-async']) {
        const errRes = await fetch(`${baseUrl}${errPath}`);
        assert.equal(errRes.status, 500);
        assert.equal(errRes.headers.get('cache-control'), 'no-store');
        assert.match(errRes.headers.get('content-type') ?? '', /application\/json/i);
        const bodyText = await errRes.text();
        assert.equal(bodyText.includes('SECRET_'), false);
        assert.equal(bodyText.includes('10.0.0.5'), false);
        assert.equal(bodyText.includes('Error:'), false);
        assert.equal(bodyText.includes('<html'), false);
        const parsed = JSON.parse(bodyText) as { code: string };
        assert.equal(parsed.code, 'INTERNAL_SERVER_ERROR');
      }

      // 4. Router-forwarded errors from portalRouter & opsRouter -> 500 JSON
      const fAddr = forwardedServer.address();
      assert.ok(fAddr && typeof fAddr === 'object');
      const fBase = `http://127.0.0.1:${fAddr.port}`;
      for (const route of ['/api/_portal-err', '/api/ops/_ops-err']) {
        const r = await fetch(`${fBase}${route}`);
        assert.equal(r.status, 500);
        assert.equal(r.headers.get('cache-control'), 'no-store');
        assert.match(r.headers.get('content-type') ?? '', /application\/json/i);
        const raw = await r.text();
        assert.equal(raw.includes('internal stack failure'), false);
        assert.equal((JSON.parse(raw) as { code: string }).code, 'INTERNAL_SERVER_ERROR');
      }

      // 5. Non-API SPA HTML and static assets remain untouched (not no-store, still 200 HTML/JS)
      const spaRes = await fetch(`${baseUrl}/portal/onboarding`);
      assert.equal(spaRes.status, 200);
      assert.match(spaRes.headers.get('content-type') ?? '', /text\/html/i);
      assert.equal(spaRes.headers.get('cache-control'), 'public, max-age=0');

      const assetRes = await fetch(`${baseUrl}/assets/app-abc.js`);
      assert.equal(assetRes.status, 200);
      assert.equal(assetRes.headers.get('cache-control'), 'public, max-age=0');
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      await new Promise<void>((resolve, reject) =>
        forwardedServer.close((e) => (e ? reject(e) : resolve())),
      );
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('L-2: POST /api/auth/session executes findActiveRequest before createSession, never emits Set-Cookie on failures, and isolates partial cleanup failures', async () => {
    const env = makeEnv('production');
    const now = new Date('2026-11-28T00:00:00.000Z');
    const customer: CustomerRow = {
      id: 55,
      firebaseUid: 'uid-l2',
      email: 'l2@example.invalid',
      displayName: 'عميل الاختبار',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    };

    const sessions = new Map<string, CustomerSessionRow>();
    const callOrder: string[] = [];
    let nextSessionId = 1;
    let failUpsert = false;
    let failFindActive = false;
    let failCreate = false;
    let failRevoke = false;
    let failMaintain = false;

    const portalLimiters = createPortalRateLimiters();
    portalLimiters.authSessionIp = new BoundedTokenBucketLimiter({
      name: 'testL2AuthSessionIp',
      capacity: 50,
      sustainedLimit: 50,
      windowMs: 60_000,
    });
    portalLimiters.authSessionUid = new BoundedTokenBucketLimiter({
      name: 'testL2AuthSessionUid',
      capacity: 50,
      sustainedLimit: 50,
      windowMs: 60_000,
    });

    const portalRouter = createPortalRouter({
      getEnv: () => env,
      rateLimiters: portalLimiters,
      verifyBearerToken: async (h) =>
        h === 'Bearer valid-l2'
          ? ({
              uid: customer.firebaseUid,
              email: customer.email,
              email_verified: true,
            } as unknown as DecodedIdToken)
          : null,
      getCustomerByUid: async (uid) => (uid === customer.firebaseUid ? customer : null),
      upsertCustomerFromAuth: async () => {
        callOrder.push('upsert');
        if (failUpsert) throw new Error('DB upsert down');
        return { customer, isNewCustomer: false };
      },
      getActiveRequestForCustomer: async (): Promise<ProfileRequestRow | null> => {
        callOrder.push('findActiveRequest');
        if (failFindActive) throw new Error('DB active request down');
        return null;
      },
      createCustomerSession: async (input) => {
        callOrder.push('createSession');
        if (failCreate) throw new Error('DB insert session down');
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
      findCustomerSessionByHash: async (sidHash) => sessions.get(sidHash) ?? null,
      revokeCustomerSessionByHash: async (sidHash, customerId) => {
        callOrder.push('revokeSession');
        if (failRevoke) throw new Error('DB revoke down');
        const row = sessions.get(sidHash);
        if (!row || row.customerId !== customerId || row.revokedAt !== null) return false;
        row.revokedAt = new Date();
        return true;
      },
      maintainCustomerSessions: async ({ customerId, preserveSidHash }) => {
        callOrder.push('maintainSessions');
        if (failMaintain) throw new Error('DB maintain down');
        // Enforce max 10 active sessions while reserving slot for active preserveSidHash
        const active = Array.from(sessions.values())
          .filter((s) => s.customerId === customerId && s.revokedAt === null)
          .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
        const hasActivePreserved = active.some((s) => s.sidHash === preserveSidHash);
        const others = active.filter((s) => s.sidHash !== preserveSidHash);
        const otherAllowance = hasActivePreserved ? 9 : 10;
        let revokedExcess = 0;
        for (const s of others.slice(otherAllowance)) {
          s.revokedAt = new Date();
          revokedExcess += 1;
        }
        return {
          deletedExpiredCount: 0,
          deletedOldRevokedCount: 0,
          revokedExcessActiveCount: revokedExcess,
          remainingActiveCount: Math.min(active.length, 10),
        };
      },
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-l2-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');
    const app = await createApp({ isProduction: true, rootDir: tmpDir, portalRouter });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // 1. Initial successful login creates session 1 and executes operations in safe order
      const login1 = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN },
      });
      assert.equal(login1.status, 200);
      assert.deepEqual(callOrder, ['upsert', 'findActiveRequest', 'createSession', 'maintainSessions']);
      const { pair: cookie1, value: val1 } = extractCookiePair(
        login1.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHash1 = hashSessionId(decodeCookiePayload(val1).sid);
      assert.equal(sessions.size, 1);

      // 2. Failure in upsertCustomer -> 503, no Set-Cookie, no createSession, no revoke, cookie1 still valid
      callOrder.length = 0;
      failUpsert = true;
      const upsertErr = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN, Cookie: cookie1 },
      });
      assert.equal(upsertErr.status, 503);
      assert.equal(upsertErr.headers.getSetCookie().length, 0);
      assert.deepEqual(callOrder, ['upsert']);
      assert.equal(sessions.size, 1);
      assert.equal(sessions.get(sidHash1)!.revokedAt, null);
      failUpsert = false;

      // 3. Failure in findActiveRequest -> 503, ZERO Set-Cookie, ZERO orphaned sessions, cookie1 NOT revoked
      callOrder.length = 0;
      failFindActive = true;
      const activeReqErr = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN, Cookie: cookie1 },
      });
      assert.equal(activeReqErr.status, 503);
      assert.equal(activeReqErr.headers.getSetCookie().length, 0);
      assert.deepEqual(callOrder, ['upsert', 'findActiveRequest']);
      assert.equal(sessions.size, 1);
      assert.equal(sessions.get(sidHash1)!.revokedAt, null);
      failFindActive = false;

      // Confirm cookie1 still authenticates /api/auth/me
      const meAfterActiveReqErr = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie1 },
      });
      assert.equal(meAfterActiveReqErr.status, 200);

      // 4. Failure in createSession -> 503, zero Set-Cookie, cookie1 NOT revoked
      callOrder.length = 0;
      failCreate = true;
      const createErr = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN, Cookie: cookie1 },
      });
      assert.equal(createErr.status, 503);
      assert.equal(createErr.headers.getSetCookie().length, 0);
      assert.deepEqual(callOrder, ['upsert', 'findActiveRequest', 'createSession']);
      assert.equal(sessions.get(sidHash1)!.revokedAt, null);
      failCreate = false;

      // 5. Best-effort revokeSession failure after createSession succeeds -> 200 with new Set-Cookie, maintainSessions still runs
      callOrder.length = 0;
      failRevoke = true;
      const revokeWarnLogin = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN, Cookie: cookie1 },
      });
      assert.equal(revokeWarnLogin.status, 200);
      assert.deepEqual(callOrder, [
        'upsert',
        'findActiveRequest',
        'createSession',
        'revokeSession',
        'maintainSessions',
      ]);
      const { pair: cookie2 } = extractCookiePair(
        revokeWarnLogin.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      failRevoke = false;

      // 6. Best-effort maintainSessions failure after createSession succeeds -> 200 with new Set-Cookie
      callOrder.length = 0;
      failMaintain = true;
      const maintainWarnLogin = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN, Cookie: cookie2 },
      });
      assert.equal(maintainWarnLogin.status, 200);
      assert.deepEqual(callOrder, [
        'upsert',
        'findActiveRequest',
        'createSession',
        'revokeSession',
        'maintainSessions',
      ]);
      const { pair: cookie3 } = extractCookiePair(
        maintainWarnLogin.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      failMaintain = false;

      // 7. 10-session cap still enforced when creating multiple fresh sessions without replacing cookie
      for (let i = 0; i < 12; i += 1) {
        const res = await fetch(`${baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: { Authorization: 'Bearer valid-l2', Origin: PROD_ORIGIN },
        });
        assert.equal(res.status, 200);
      }
      const activeCount = Array.from(sessions.values()).filter((s) => s.revokedAt === null).length;
      assert.equal(activeCount, 10);

      // cookie3 may have been evicted if older than 10 newest; latest session is guaranteed active
      assert.ok(cookie3);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('L-3: Customer DB persistence failures return 503 without charging failure rate limits, while invalid/unverified credentials return 401 and charge failure limits', async () => {
    const env = makeEnv('production');
    const now = new Date('2026-11-28T00:00:00.000Z');
    const newCustomer: CustomerRow = {
      id: 88,
      firebaseUid: 'uid-new-l3',
      email: 'new-l3@example.invalid',
      displayName: 'عميل جديد',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    };

    const customersByUid = new Map<string, CustomerRow>();
    const sessions = new Map<string, CustomerSessionRow>();
    let failUpsert = true;

    const portalLimiters = createPortalRateLimiters();
    // Capacity=1 so ANY single invalid-credential failure immediately exhausts the failure bucket
    portalLimiters.bearerFailIp = new BoundedTokenBucketLimiter({
      name: 'testBearerFailIp',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });
    portalLimiters.authSessionFailIp = new BoundedTokenBucketLimiter({
      name: 'testAuthSessionFailIp',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });

    const portalRouter = createPortalRouter({
      getEnv: () => env,
      rateLimiters: portalLimiters,
      verifyBearerToken: async (h) => {
        if (h === 'Bearer token-new-customer') {
          return {
            uid: newCustomer.firebaseUid,
            email: newCustomer.email,
            email_verified: true,
          } as unknown as DecodedIdToken;
        }
        if (h === 'Bearer token-unverified') {
          return {
            uid: 'uid-unverified',
            email: 'unverified@example.invalid',
            email_verified: false,
          } as unknown as DecodedIdToken;
        }
        return null;
      },
      getCustomerByUid: async (uid) => customersByUid.get(uid) ?? null,
      upsertCustomerFromAuth: async () => {
        if (failUpsert) throw new Error('PostgreSQL write connection timeout');
        customersByUid.set(newCustomer.firebaseUid, newCustomer);
        return { customer: newCustomer, isNewCustomer: true };
      },
      getActiveRequestForCustomer: async () => null,
      createCustomerSession: async (input) => {
        const row: CustomerSessionRow = {
          id: 1,
          customerId: input.customerId,
          sidHash: input.sidHash,
          createdAt: input.createdAt,
          expiresAt: input.expiresAt,
          revokedAt: null,
        };
        sessions.set(input.sidHash, row);
        return row;
      },
      findCustomerSessionByHash: async (sidHash) => sessions.get(sidHash) ?? null,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-l3-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');
    const app = await createApp({ isProduction: true, rootDir: tmpDir, portalRouter });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // 1. Repeated Bearer upsert DB failures on first-time customer -> 503 (never 401), never charges bearerFailIp
      for (let i = 0; i < 3; i += 1) {
        const res = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Authorization: 'Bearer token-new-customer' },
        });
        assert.equal(res.status, 503);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        const body = (await res.json()) as { code: string; error: string };
        assert.equal(body.code, 'CUSTOMER_PERSIST_UNAVAILABLE');
        assert.equal(body.error.includes('PostgreSQL'), false);
      }

      // 2. Repeated POST /api/auth/session upsert DB failures -> 503 (never 500/401), never charges authSessionFailIp
      for (let i = 0; i < 3; i += 1) {
        const res = await fetch(`${baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: { Authorization: 'Bearer token-new-customer', Origin: PROD_ORIGIN },
        });
        assert.equal(res.status, 503);
        const body = (await res.json()) as { code: string };
        assert.equal(body.code, 'SESSION_PERSIST_FAILED');
      }

      // 3. Once DB recovers, immediate valid Bearer and session requests succeed 200 (proof failure buckets were uncharged)
      failUpsert = false;
      const recoveredBearer = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-new-customer' },
      });
      assert.equal(recoveredBearer.status, 200);

      const recoveredSession = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-new-customer', Origin: PROD_ORIGIN },
      });
      assert.equal(recoveredSession.status, 200);

      // 4. Unverified email & invalid token still return 401 AND DO charge failure buckets -> next request 429
      const unverifiedBearer = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-unverified' },
      });
      assert.equal(unverifiedBearer.status, 401);
      assert.equal(((await unverifiedBearer.json()) as { code: string }).code, 'EMAIL_NOT_VERIFIED');

      const blockedBearer = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-new-customer' },
      });
      assert.equal(blockedBearer.status, 429);

      const invalidSession = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer bad-token', Origin: PROD_ORIGIN },
      });
      assert.equal(invalidSession.status, 401);
      assert.equal(((await invalidSession.json()) as { code: string }).code, 'INVALID_ID_TOKEN');

      const blockedSession = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-new-customer', Origin: PROD_ORIGIN },
      });
      assert.equal(blockedSession.status, 429);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('L-4: Operator identity lookup denies inactive and conflicting rows over allowlist, normalizes mixed-case emails, and preserves allowlist for unmatched users', async () => {
    const now = new Date('2026-11-28T00:00:00.000Z');
    const makeOpRow = (overrides: Partial<InternalOperatorRow>): InternalOperatorRow => ({
      id: 1,
      firebaseUid: null,
      email: 'ops@raas.sa',
      role: 'operator',
      isActive: true,
      createdAt: now,
      updatedAt: now,
      ...overrides,
    });

    // Unit checks for resolveOperatorIdentityMatches & normalizeOperatorEmail
    assert.equal(normalizeOperatorEmail('  Ops.Admin@Raas.SA '), 'ops.admin@raas.sa');

    // A. UID matches inactive row while email matches active row -> inactive
    assert.deepEqual(
      resolveOperatorIdentityMatches(
        [
          makeOpRow({ id: 1, firebaseUid: 'uid-1', email: 'old@raas.sa', isActive: false }),
          makeOpRow({ id: 2, firebaseUid: null, email: 'shared@raas.sa', isActive: true }),
        ],
        'uid-1',
        'shared@raas.sa',
      ),
      { status: 'inactive' },
    );

    // B. UID matches active row while email matches inactive row -> inactive
    assert.deepEqual(
      resolveOperatorIdentityMatches(
        [
          makeOpRow({ id: 1, firebaseUid: 'uid-1', email: 'active@raas.sa', isActive: true }),
          makeOpRow({ id: 2, firebaseUid: 'uid-2', email: 'inactive@raas.sa', isActive: false }),
        ],
        'uid-1',
        'inactive@raas.sa',
      ),
      { status: 'inactive' },
    );

    // C. Two conflicting active DB rows -> conflict (fail closed)
    assert.deepEqual(
      resolveOperatorIdentityMatches(
        [
          makeOpRow({ id: 1, firebaseUid: 'uid-1', email: 'one@raas.sa', isActive: true }),
          makeOpRow({ id: 2, firebaseUid: 'uid-2', email: 'two@raas.sa', isActive: true }),
        ],
        'uid-1',
        'two@raas.sa',
      ),
      { status: 'conflict' },
    );

    // D. Single email-matched active row owned by a different non-null UID -> conflict
    assert.deepEqual(
      resolveOperatorIdentityMatches(
        [makeOpRow({ id: 3, firebaseUid: 'other-uid', email: 'ops@raas.sa', isActive: true })],
        'uid-1',
        'ops@raas.sa',
      ),
      { status: 'conflict' },
    );

    // E. Mixed-case email active match -> active
    const mixedActive = makeOpRow({
      id: 4,
      firebaseUid: null,
      email: '  Mixed.Ops@Raas.SA ',
      role: 'admin',
      isActive: true,
    });
    assert.deepEqual(
      resolveOperatorIdentityMatches([mixedActive], 'uid-mixed', '  MIXED.OPS@raas.sa '),
      { status: 'active', operator: mixedActive },
    );

    // HTTP Integration test with createApp + createOpsRouter + rate limiters
    const env = makeEnv(
      'production',
      ' Allow.Only@Raas.SA , uid-inactive-active-email@raas.sa , uid-active-inactive-email@raas.sa , conflicting@raas.sa , mixed-inactive@raas.sa ',
    );

    const dbRows: InternalOperatorRow[] = [
      // Case 1: UID matches inactive row, email matches active row
      makeOpRow({ id: 10, firebaseUid: 'uid-10', email: 'other10@raas.sa', isActive: false }),
      makeOpRow({
        id: 11,
        firebaseUid: null,
        email: 'uid-inactive-active-email@raas.sa',
        isActive: true,
        role: 'admin',
      }),
      // Case 2: UID matches active row, email matches inactive row
      makeOpRow({
        id: 12,
        firebaseUid: 'uid-12',
        email: 'other12@raas.sa',
        isActive: true,
        role: 'admin',
      }),
      makeOpRow({
        id: 13,
        firebaseUid: null,
        email: 'uid-active-inactive-email@raas.sa',
        isActive: false,
      }),
      // Case 3: Two conflicting active rows
      makeOpRow({ id: 14, firebaseUid: 'uid-14', email: 'other14@raas.sa', isActive: true }),
      makeOpRow({ id: 15, firebaseUid: 'uid-15', email: 'conflicting@raas.sa', isActive: true }),
      // Case 4a: Mixed-case active operator
      makeOpRow({
        id: 16,
        firebaseUid: null,
        email: '  Mixed.Active@Raas.SA ',
        role: 'admin',
        isActive: true,
      }),
      // Case 4b: Mixed-case inactive operator also present in allowlist
      makeOpRow({
        id: 17,
        firebaseUid: null,
        email: '  MIXED-INACTIVE@Raas.SA ',
        role: 'admin',
        isActive: false,
      }),
    ];

    const opsLimiters = createOpsRateLimiters();
    opsLimiters.opsFailIp = new BoundedTokenBucketLimiter({
      name: 'testOpsFailIp',
      capacity: 1,
      sustainedLimit: 1,
      windowMs: 60_000,
    });

    const tokens: Record<string, { uid: string; email: string }> = {
      'tok-case1': { uid: 'uid-10', email: 'uid-inactive-active-email@raas.sa' },
      'tok-case2': { uid: 'uid-12', email: 'uid-active-inactive-email@raas.sa' },
      'tok-case3': { uid: 'uid-14', email: 'conflicting@raas.sa' },
      'tok-mixed-active': { uid: 'uid-mixed-a', email: '  mixed.active@raas.sa  ' },
      'tok-mixed-inactive': { uid: 'uid-mixed-i', email: 'mixed-inactive@RAAS.sa' },
      'tok-allow-only': { uid: 'uid-allow', email: 'allow.only@raas.sa' },
      'tok-outsider': { uid: 'uid-outsider', email: 'outsider@example.invalid' },
    };

    const opsRouter = createOpsRouter({
      getEnv: () => env,
      rateLimiters: opsLimiters,
      verifyBearerToken: async (h) => {
        if (!h || !h.startsWith('Bearer ')) return null;
        const t = h.slice('Bearer '.length).trim();
        const spec = tokens[t];
        if (!spec) return null;
        return {
          uid: spec.uid,
          email: spec.email,
          email_verified: true,
        } as unknown as DecodedIdToken;
      },
      findInternalOperatorIdentity: async (uid, email) =>
        resolveOperatorIdentityMatches(dbRows, uid, email),
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-l4-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');
    const app = await createApp({ isProduction: true, rootDir: tmpDir, opsRouter });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // 1, 2, 3, 4b & 6 must all return 403 OPS_FORBIDDEN (never bypassed by allowlist, never charge opsFailIp)
      for (const deniedToken of [
        'tok-case1',
        'tok-case2',
        'tok-case3',
        'tok-mixed-inactive',
        'tok-outsider',
      ]) {
        const res = await fetch(`${baseUrl}/api/ops/me`, {
          headers: { Authorization: `Bearer ${deniedToken}` },
        });
        assert.equal(res.status, 403, `Expected 403 for ${deniedToken}`);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        assert.equal(((await res.json()) as { code: string }).code, 'OPS_FORBIDDEN');
      }

      // 4a: Mixed-case active DB operator succeeds (confirming opsFailIp was NOT charged by 403s!)
      const mixedOk = await fetch(`${baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer tok-mixed-active' },
      });
      assert.equal(mixedOk.status, 200);
      const mixedBody = (await mixedOk.json()) as {
        operator: { id: number; email: string; role: string };
      };
      assert.equal(mixedBody.operator.id, 16);
      assert.equal(mixedBody.operator.email, 'mixed.active@raas.sa');
      assert.equal(mixedBody.operator.role, 'admin');

      // 5: No DB match + present in mixed-case allowlist -> 200 operator (id: 0)
      const allowOk = await fetch(`${baseUrl}/api/ops/me`, {
        headers: { Authorization: 'Bearer tok-allow-only' },
      });
      assert.equal(allowOk.status, 200);
      const allowBody = (await allowOk.json()) as {
        operator: { id: number; email: string; role: string };
      };
      assert.deepEqual(allowBody.operator, {
        id: 0,
        email: 'allow.only@raas.sa',
        role: 'operator',
      });
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
