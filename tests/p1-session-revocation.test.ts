import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { createApp } from '../server.ts';
import { createRequireCustomerAuth, type CustomerAuthRequest } from '../src/auth/middleware.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
  hashSessionId,
  signCustomerSession,
} from '../src/auth/session.ts';
import type { CustomerRow, CustomerSessionRow } from '../src/db/schema.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';
import {
  ACCOUNT_IDENTITY_MISMATCH_MESSAGE,
  ApiResponseError,
  BROWSER_LOCK_UNAVAILABLE_MESSAGE,
  createCustomerAuthCoordinator,
  EXPECTED_FIREBASE_UID_HEADER,
  performServerVerifiedLogout,
  PREVIEW_SESSION_REFRESH_MESSAGE,
  withBrowserAuthLock,
  type BrowserAuthLockLike,
  type SessionSyncFirebaseUser,
} from '../src/portal/context/AuthContext.tsx';
import type { CustomerProfile, ProfileRequestSummary } from '../src/shared/contracts.ts';

const TRUSTED_ORIGIN = 'https://raas.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex');

function makeProdEnv(): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    PORT: '0',
    SQL_HOST: '/cloudsql/test-instance',
    SQL_DB_NAME: 'raas_db',
    SQL_USER: 'raas_app',
    SQL_PASSWORD: 'test-password',
    APP_URL: TRUSTED_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
  };
}

function makeCustomers(): Record<string, CustomerRow> {
  const now = new Date('2026-11-24T00:00:00.000Z');
  return {
    'uid-a': {
      id: 101,
      firebaseUid: 'uid-a',
      email: 'a@saudi-biz.sa',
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
      email: 'b@saudi-biz.sa',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    },
  };
}

function extractCookieValue(setCookies: string[], cookieName: string): { pair: string; value: string } {
  const matched = setCookies.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  const pair = matched.split(';')[0];
  return {
    pair,
    value: pair.slice(`${cookieName}=`.length),
  };
}

function decodeCookiePayload(cookieValue: string): { uid: string; cid: number; sid: string; iat: number; exp: number } {
  const [encodedPayload] = cookieValue.split('.');
  return JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
}

interface SessionServerOptions {
  failCreate?: boolean;
  failLookup?: boolean;
  failRevoke?: boolean;
  failCustomerLookup?: boolean;
}

async function startSessionTestServer(options: SessionServerOptions = {}) {
  const prodEnv = makeProdEnv();
  const customersByUid = makeCustomers();
  const sessions = new Map<string, CustomerSessionRow>();
  let nextId = 1;

  const portalDeps = {
    getEnv: () => prodEnv,
    verifyBearerToken: async (authHeader: string | undefined): Promise<DecodedIdToken | null> => {
      if (authHeader === 'Bearer token-a') {
        return {
          uid: 'uid-a',
          email: 'a@saudi-biz.sa',
          email_verified: true,
        } as unknown as DecodedIdToken;
      }
      if (authHeader === 'Bearer token-b') {
        return {
          uid: 'uid-b',
          email: 'b@saudi-biz.sa',
          email_verified: true,
        } as unknown as DecodedIdToken;
      }
      return null;
    },
    getCustomerByUid: async (uid: string) => {
      if (options.failCustomerLookup) {
        throw new Error('DB connection lost during customer lookup');
      }
      return customersByUid[uid] ?? null;
    },
    upsertCustomerFromAuth: async (input: { firebaseUid: string }) => ({
      customer: customersByUid[input.firebaseUid],
      isNewCustomer: false,
    }),
    getActiveRequestForCustomer: async () => null,
    createCustomerSession: async (input: {
      customerId: number;
      sidHash: string;
      createdAt: Date;
      expiresAt: Date;
    }): Promise<CustomerSessionRow> => {
      if (options.failCreate) {
        throw new Error('DB connection refused during insert');
      }
      const row: CustomerSessionRow = {
        id: nextId++,
        customerId: input.customerId,
        sidHash: input.sidHash,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
        revokedAt: null,
      };
      sessions.set(input.sidHash, row);
      return row;
    },
    findCustomerSessionByHash: async (sidHash: string): Promise<CustomerSessionRow | null> => {
      if (options.failLookup) {
        throw new Error('DB timeout during session lookup');
      }
      return sessions.get(sidHash) ?? null;
    },
    revokeCustomerSessionByHash: async (sidHash: string, customerId: number): Promise<boolean> => {
      if (options.failRevoke) {
        throw new Error('DB timeout during session revoke');
      }
      const existing = sessions.get(sidHash);
      if (!existing || existing.customerId !== customerId || existing.revokedAt !== null) {
        return false;
      }
      existing.revokedAt = new Date();
      return true;
    },
  };

  const portalRouter = createPortalRouter(portalDeps);
  const requireCustomerAuth = createRequireCustomerAuth(portalDeps);

  const mutationRouter = express.Router();
  mutationRouter.post('/_test/mutation', requireCustomerAuth, (req: CustomerAuthRequest, res) => {
    res.status(200).json({ ok: true, customerId: req.customer?.id });
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p1-session-'));
  fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');

  const app = await createApp({
    isProduction: true,
    rootDir: tmpDir,
    portalRouter,
    extraApiRouter: mutationRouter,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    prodEnv,
    sessions,
    options,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

describe('P1-1 Server-Side Customer Session Revocation', () => {
  it('1 & 2. Persists SHA-256 sid_hash in DB (never raw sid) and allows active session on GET and POST', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(loginRes.status, 200);
      const { pair: cookiePair, value: cookieValue } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const loginBody = (await loginRes.json()) as { csrfToken: string; customer: { id: number } };

      const decodedCookie = decodeCookiePayload(cookieValue);
      const expectedHash = hashSessionId(decodedCookie.sid);

      assert.equal(srv.sessions.size, 1);
      assert.equal(srv.sessions.has(decodedCookie.sid), false);
      const storedRow = srv.sessions.get(expectedHash);
      assert.ok(storedRow);
      assert.equal(storedRow.customerId, 101);
      assert.equal(storedRow.sidHash, expectedHash);
      assert.match(storedRow.sidHash, /^[0-9a-f]{64}$/);
      assert.equal(storedRow.revokedAt, null);
      assert.ok(storedRow.expiresAt.getTime() > Date.now());
      assert.equal(JSON.stringify(loginBody).includes(decodedCookie.sid), false);
      assert.equal(JSON.stringify(loginBody).includes(expectedHash), false);

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(meRes.status, 200);

      const mutRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: loginBody.csrfToken,
        },
      });
      assert.equal(mutRes.status, 200);
      assert.deepEqual(await mutRes.json(), { ok: true, customerId: 101 });
    } finally {
      await srv.close();
    }
  });

  it('3. Rejects a session whose DB record has been revoked', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair, value: cookieValue } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken } = (await loginRes.json()) as { csrfToken: string };
      const sidHash = hashSessionId(decodeCookiePayload(cookieValue).sid);

      srv.sessions.get(sidHash)!.revokedAt = new Date();

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(meRes.status, 401);
      assert.equal(((await meRes.json()) as { code: string }).code, 'SESSION_REVOKED');

      const mutRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrfToken,
        },
      });
      assert.equal(mutRes.status, 401);
      assert.equal(((await mutRes.json()) as { code: string }).code, 'SESSION_REVOKED');
    } finally {
      await srv.close();
    }
  });

  it('4. Rejects a session whose DB expiresAt has passed even if the cookie exp is still in the future', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair, value: cookieValue } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHash = hashSessionId(decodeCookiePayload(cookieValue).sid);

      srv.sessions.get(sidHash)!.expiresAt = new Date(Date.now() - 5000);

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(meRes.status, 401);
      assert.equal(((await meRes.json()) as { code: string }).code, 'SESSION_EXPIRED');
    } finally {
      await srv.close();
    }
  });

  it('5. Rejects a validly signed cookie whose session record is missing from DB', async () => {
    const srv = await startSessionTestServer();
    try {
      const forgedValidSig = signCustomerSession('uid-a', 101, srv.prodEnv);
      const cookiePair = `${CUSTOMER_SESSION_COOKIE}=${forgedValidSig.token}`;

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(meRes.status, 401);
      assert.equal(((await meRes.json()) as { code: string }).code, 'SESSION_INVALID');
    } finally {
      await srv.close();
    }
  });

  it('6. Rejects session when DB customerId does not match cookie payload cid, and isolates customer revocation', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginA = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePairA, value: cookieValA } = extractCookieValue(
        loginA.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHashA = hashSessionId(decodeCookiePayload(cookieValA).sid);

      const loginB = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-b', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePairB, value: cookieValB } = extractCookieValue(
        loginB.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken: csrfB } = (await loginB.json()) as { csrfToken: string };
      const sidHashB = hashSessionId(decodeCookiePayload(cookieValB).sid);

      // Simulate ownership mismatch on A's DB row
      srv.sessions.get(sidHashA)!.customerId = 202;

      const meARes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePairA },
      });
      assert.equal(meARes.status, 401);
      assert.equal(((await meARes.json()) as { code: string }).code, 'SESSION_INVALID');

      // Restore A's ownership and verify B logging out cannot revoke A's session
      srv.sessions.get(sidHashA)!.customerId = 101;
      const logoutBRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookiePairB,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrfB,
        },
      });
      assert.equal(logoutBRes.status, 200);
      assert.ok(srv.sessions.get(sidHashB)!.revokedAt !== null);
      assert.equal(srv.sessions.get(sidHashA)!.revokedAt, null);

      const meAStillValid = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePairA },
      });
      assert.equal(meAStillValid.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('7 & 8. Logout revokes only the current session, copied cookie reuse is rejected immediately, and repeated logout is safe', async () => {
    const srv = await startSessionTestServer();
    try {
      // Create two concurrent sessions for customer A
      const login1 = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookie1, value: val1 } = extractCookieValue(
        login1.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken: csrf1 } = (await login1.json()) as { csrfToken: string };

      const login2 = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookie2 } = extractCookieValue(
        login2.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );

      // Logout session 1
      const logout1 = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookie1,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrf1,
        },
      });
      assert.equal(logout1.status, 200);
      assert.deepEqual(await logout1.json(), { ok: true });

      const sidHash1 = hashSessionId(decodeCookiePayload(val1).sid);
      assert.ok(srv.sessions.get(sidHash1)!.revokedAt !== null);

      // Reuse copied cookie 1 -> rejected immediately
      const reuseMe = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie1 },
      });
      assert.equal(reuseMe.status, 401);
      assert.equal(((await reuseMe.json()) as { code: string }).code, 'SESSION_REVOKED');

      const reuseMut = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: cookie1,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrf1,
        },
      });
      assert.equal(reuseMut.status, 401);
      assert.equal(((await reuseMut.json()) as { code: string }).code, 'SESSION_REVOKED');

      // Session 2 for the same customer remains active
      const me2 = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie2 },
      });
      assert.equal(me2.status, 200);

      // Repeated logout with copied cookie 1 succeeds idempotently
      const logout1Again = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookie1,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrf1,
        },
      });
      assert.equal(logout1Again.status, 200);
      assert.deepEqual(await logout1Again.json(), { ok: true });
    } finally {
      await srv.close();
    }
  });

  it('9. DB failure during session creation fails cleanly and never emits a session cookie', async () => {
    const srv = await startSessionTestServer({ failCreate: true });
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(loginRes.status, 503);
      const body = (await loginRes.json()) as { code: string; error: string };
      assert.equal(body.code, 'SESSION_PERSIST_FAILED');
      assert.equal(body.error.includes('DB connection refused'), false);
      assert.equal(loginRes.headers.getSetCookie().length, 0);
      assert.equal(srv.sessions.size, 0);
    } finally {
      await srv.close();
    }
  });

  it('10. DB failure during session lookup fails closed (503) and never allows access', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken } = (await loginRes.json()) as { csrfToken: string };

      srv.options.failLookup = true;

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(meRes.status, 503);
      const meBody = (await meRes.json()) as { code: string; error: string };
      assert.equal(meBody.code, 'SESSION_VERIFICATION_UNAVAILABLE');
      assert.equal(meBody.error.includes('DB timeout'), false);

      const mutRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrfToken,
        },
      });
      assert.equal(mutRes.status, 503);
      assert.equal(((await mutRes.json()) as { code: string }).code, 'SESSION_VERIFICATION_UNAVAILABLE');
    } finally {
      await srv.close();
    }
  });

  it('11. DB failure during logout revocation returns 503 safely and does not clear cookie or mask failure', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair, value: cookieValue } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken } = (await loginRes.json()) as { csrfToken: string };
      const sidHash = hashSessionId(decodeCookiePayload(cookieValue).sid);

      srv.options.failRevoke = true;

      const logoutRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrfToken,
        },
      });
      assert.equal(logoutRes.status, 503);
      const body = (await logoutRes.json()) as { code: string; error: string };
      assert.equal(body.code, 'SESSION_REVOCATION_FAILED');
      assert.equal(body.error.includes('DB timeout'), false);
      assert.equal(logoutRes.headers.getSetCookie().length, 0);
      assert.equal(srv.sessions.get(sidHash)!.revokedAt, null);
    } finally {
      await srv.close();
    }
  });

  it('12. DB failure in findCustomerByUid returns 503 (never 401) for both cookie and Bearer auth', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );

      srv.options.failCustomerLookup = true;

      const cookieMeRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(cookieMeRes.status, 503);
      const cookieBody = (await cookieMeRes.json()) as { code: string; error: string };
      assert.equal(cookieBody.code, 'SESSION_VERIFICATION_UNAVAILABLE');
      assert.equal(cookieBody.error.includes('DB connection lost'), false);

      const bearerMeRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Authorization: 'Bearer token-a' },
      });
      assert.equal(bearerMeRes.status, 503);
      const bearerBody = (await bearerMeRes.json()) as { code: string; error: string };
      assert.equal(bearerBody.code, 'CUSTOMER_LOOKUP_UNAVAILABLE');
      assert.equal(bearerBody.error.includes('DB connection lost'), false);
    } finally {
      await srv.close();
    }
  });

  it('13. Bearer-authenticated /api/auth/me ignores stale or revoked cookies and returns csrfToken=null', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken } = (await loginRes.json()) as { csrfToken: string };

      const logoutRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: csrfToken,
        },
      });
      assert.equal(logoutRes.status, 200);

      const bearerMeRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          Authorization: 'Bearer token-a',
          Cookie: cookiePair,
        },
      });
      assert.equal(bearerMeRes.status, 200);
      const bearerBody = (await bearerMeRes.json()) as { csrfToken: string | null };
      assert.equal(bearerBody.csrfToken, null);
    } finally {
      await srv.close();
    }
  });

  it('14. performServerVerifiedLogout fails closed on 503 DB failure, 403 origin mismatch, HTML proxy response, and network errors', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookiePair, value: cookieValue } = extractCookieValue(
        loginRes.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const { csrfToken } = (await loginRes.json()) as { csrfToken: string };
      const sidHash = hashSessionId(decodeCookiePayload(cookieValue).sid);

      // Helper simulating browser credentials: 'include' + Origin header
      const makeBrowserFetch =
        (origin: string): typeof fetch =>
        (input, init) => {
          const headers = new Headers(init?.headers);
          headers.set('Cookie', cookiePair);
          if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
            headers.set('Origin', origin);
          }
          return fetch(input, { ...init, headers });
        };

      // A. DB failure (503) must reject so UI does not silently clear local session
      srv.options.failRevoke = true;
      let currentCsrf: string | null = csrfToken;
      await assert.rejects(
        () =>
          performServerVerifiedLogout({
            getCsrfToken: () => currentCsrf,
            setCsrfToken: (t) => {
              currentCsrf = t;
            },
            fetchImpl: makeBrowserFetch(TRUSTED_ORIGIN),
            apiBaseUrl: srv.baseUrl,
          }),
        (err: unknown) =>
          err instanceof ApiResponseError &&
          err.status === 503 &&
          err.code === 'SESSION_REVOCATION_FAILED',
      );
      assert.equal(srv.sessions.get(sidHash)!.revokedAt, null);

      // B. Foreign Origin (403 ORIGIN_MISMATCH) must reject without retrying or clearing
      srv.options.failRevoke = false;
      await assert.rejects(
        () =>
          performServerVerifiedLogout({
            getCsrfToken: () => currentCsrf,
            setCsrfToken: (t) => {
              currentCsrf = t;
            },
            fetchImpl: makeBrowserFetch('https://evil.example'),
            apiBaseUrl: srv.baseUrl,
          }),
        (err: unknown) =>
          err instanceof ApiResponseError &&
          err.status === 403 &&
          err.code === 'ORIGIN_MISMATCH',
      );
      assert.equal(srv.sessions.get(sidHash)!.revokedAt, null);

      // C. Proxy HTML interception must reject with PREVIEW_SESSION_REFRESH_MESSAGE
      await assert.rejects(
        () =>
          performServerVerifiedLogout({
            getCsrfToken: () => currentCsrf,
            setCsrfToken: (t) => {
              currentCsrf = t;
            },
            fetchImpl: async () =>
              new Response('<!doctype html><html><body>Cookie check</body></html>', {
                status: 200,
                headers: { 'Content-Type': 'text/html; charset=utf-8' },
              }),
            apiBaseUrl: srv.baseUrl,
          }),
        (err: unknown) =>
          err instanceof ApiResponseError &&
          err.code === 'HTML_RESPONSE_RECEIVED' &&
          err.message === PREVIEW_SESSION_REFRESH_MESSAGE,
      );

      // D. Network error must reject
      await assert.rejects(() =>
        performServerVerifiedLogout({
          getCsrfToken: () => currentCsrf,
          setCsrfToken: (t) => {
            currentCsrf = t;
          },
          fetchImpl: async () => {
            throw new TypeError('Failed to fetch');
          },
          apiBaseUrl: srv.baseUrl,
        }),
      );

      // E. Retry once DB/network is healthy succeeds and revokes server session
      const result = await performServerVerifiedLogout({
        getCsrfToken: () => currentCsrf,
        setCsrfToken: (t) => {
          currentCsrf = t;
        },
        fetchImpl: makeBrowserFetch(TRUSTED_ORIGIN),
        apiBaseUrl: srv.baseUrl,
      });
      assert.deepEqual(result, { ok: true, alreadyInactive: false });
      assert.ok(srv.sessions.get(sidHash)!.revokedAt !== null);
    } finally {
      await srv.close();
    }
  });

  it('15. performServerVerifiedLogout recovers missing/stale CSRF via cookie-only /api/auth/me and handles already-revoked 401 cleanly', async () => {
    const srv = await startSessionTestServer();
    try {
      // Case A: Missing in-memory CSRF token recovered via cookie-only GET /api/auth/me -> revokes session
      const login1 = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookie1, value: val1 } = extractCookieValue(
        login1.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHash1 = hashSessionId(decodeCookiePayload(val1).sid);

      const csrfState1: { token: string | null } = { token: null };
      const res1 = await performServerVerifiedLogout({
        getCsrfToken: () => csrfState1.token,
        setCsrfToken: (t) => {
          csrfState1.token = t;
        },
        fetchImpl: (input, init) => {
          const headers = new Headers(init?.headers);
          headers.set('Cookie', cookie1);
          if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
            headers.set('Origin', TRUSTED_ORIGIN);
          }
          return fetch(input, { ...init, headers });
        },
        apiBaseUrl: srv.baseUrl,
      });
      assert.deepEqual(res1, { ok: true, alreadyInactive: false });
      assert.ok(csrfState1.token && csrfState1.token.length >= 32);
      assert.ok(srv.sessions.get(sidHash1)!.revokedAt !== null);

      // Case B: Stale CSRF token recovers via GET /api/auth/me and retries POST /api/auth/logout once
      const login2 = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      const { pair: cookie2, value: val2 } = extractCookieValue(
        login2.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHash2 = hashSessionId(decodeCookiePayload(val2).sid);

      let csrf2: string | null = 'stale-invalid-csrf-token';
      const res2 = await performServerVerifiedLogout({
        getCsrfToken: () => csrf2,
        setCsrfToken: (t) => {
          csrf2 = t;
        },
        fetchImpl: (input, init) => {
          const headers = new Headers(init?.headers);
          headers.set('Cookie', cookie2);
          if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
            headers.set('Origin', TRUSTED_ORIGIN);
          }
          return fetch(input, { ...init, headers });
        },
        apiBaseUrl: srv.baseUrl,
      });
      assert.deepEqual(res2, { ok: true, alreadyInactive: false });
      assert.ok(srv.sessions.get(sidHash2)!.revokedAt !== null);

      // Case C: Server already revoked the session (GET /api/auth/me -> 401 SESSION_REVOKED) -> safe local cleanup
      let csrf3: string | null = 'stale-token';
      const res3 = await performServerVerifiedLogout({
        getCsrfToken: () => csrf3,
        setCsrfToken: (t) => {
          csrf3 = t;
        },
        fetchImpl: (input, init) => {
          const headers = new Headers(init?.headers);
          headers.set('Cookie', cookie2);
          if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
            headers.set('Origin', TRUSTED_ORIGIN);
          }
          return fetch(input, { ...init, headers });
        },
        apiBaseUrl: srv.baseUrl,
      });
      assert.deepEqual(res3, { ok: true, alreadyInactive: true });
    } finally {
      await srv.close();
    }
  });
});

function makeFirebaseUser(
  uid: string,
  email: string,
  options: { emailVerified?: boolean; getIdToken?: () => Promise<string> } = {},
): SessionSyncFirebaseUser {
  return {
    uid,
    email,
    emailVerified: options.emailVerified ?? true,
    getIdToken: options.getIdToken ?? (async () => (uid === 'uid-a' ? 'token-a' : 'token-b')),
  };
}

function makeCoordinatorHarness(options: {
  fetchImpl: typeof fetch;
  apiBaseUrl?: string;
  initialUser?: SessionSyncFirebaseUser | null;
  acquireBrowserAuthLock?: <T>(task: () => Promise<T>) => Promise<T>;
}) {
  let currentFirebaseUser: SessionSyncFirebaseUser | null = options.initialUser ?? null;
  let authenticatedFirebaseUid: string | null = null;
  let csrfToken: string | null = null;
  let idToken: string | null = null;
  let customer: CustomerProfile | null = null;
  let activeRequest: ProfileRequestSummary | null = null;
  let isNewCustomer = false;
  let error: string | null = null;
  let lastTestTrace: { endpoint: string } | null = null;
  let signOutCalls = 0;

  const coordinator = createCustomerAuthCoordinator({
    getCurrentFirebaseUser: () => currentFirebaseUser,
    getAuthenticatedFirebaseUid: () => authenticatedFirebaseUid,
    setAuthenticatedFirebaseUid: (uid) => {
      authenticatedFirebaseUid = uid;
    },
    getCsrfToken: () => csrfToken,
    setCsrfToken: (token) => {
      csrfToken = token;
    },
    setIdToken: (token) => {
      idToken = token;
    },
    applySessionSnapshot: (snapshot) => {
      authenticatedFirebaseUid = snapshot.authenticatedUid;
      csrfToken = snapshot.csrfToken;
      if (snapshot.idToken !== undefined) {
        idToken = snapshot.idToken;
      }
      customer = snapshot.customer;
      activeRequest = snapshot.activeRequest;
      isNewCustomer = snapshot.isNewCustomer;
    },
    clearSessionState: (opts) => {
      authenticatedFirebaseUid = null;
      csrfToken = null;
      idToken = null;
      customer = null;
      activeRequest = null;
      isNewCustomer = false;
      if (opts?.clearTestTrace) {
        lastTestTrace = null;
      }
    },
    setError: (msg) => {
      error = msg;
    },
    signOutFirebase: async () => {
      signOutCalls += 1;
      currentFirebaseUser = null;
    },
    fetchImpl: options.fetchImpl,
    apiBaseUrl: options.apiBaseUrl ?? '',
    acquireBrowserAuthLock:
      options.acquireBrowserAuthLock ?? (<T>(task: () => Promise<T>) => task()),
  });

  return {
    coordinator,
    setCurrentFirebaseUser: (user: SessionSyncFirebaseUser | null) => {
      currentFirebaseUser = user;
    },
    setLastTestTrace: (trace: { endpoint: string } | null) => {
      lastTestTrace = trace;
    },
    getState: () => ({
      currentFirebaseUser,
      authenticatedFirebaseUid,
      csrfToken,
      idToken,
      customer,
      activeRequest,
      isNewCustomer,
      error,
      lastTestTrace,
      signOutCalls,
    }),
  };
}

function createNonReentrantLockManager(): BrowserAuthLockLike & {
  getMaxConcurrent: () => number;
  getAcquireCount: () => number;
} {
  let held = false;
  let activeCount = 0;
  let maxConcurrent = 0;
  let acquireCount = 0;
  const waiters: Array<() => void> = [];

  return {
    getMaxConcurrent: () => maxConcurrent,
    getAcquireCount: () => acquireCount,
    request: async <T>(
      _name: string,
      _options: { mode: 'exclusive' },
      callback: () => Promise<T>,
    ): Promise<T> => {
      if (held) {
        await new Promise<void>((resolve) => {
          waiters.push(resolve);
        });
      }
      held = true;
      acquireCount += 1;
      activeCount += 1;
      maxConcurrent = Math.max(maxConcurrent, activeCount);
      try {
        return await callback();
      } finally {
        activeCount -= 1;
        held = false;
        const next = waiters.shift();
        if (next) {
          next();
        }
      }
    },
  };
}

describe('P2 Customer Session Lifecycle, Single-Flight & Race Guards', () => {
  it('16. GET /api/auth/me enforces constant-time X-Expected-Firebase-Uid check and rejects Bearer-only identity check', async () => {
    const srv = await startSessionTestServer();
    try {
      const loginA = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      assert.equal(loginA.status, 200);
      const { pair: cookieA } = extractCookieValue(
        loginA.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );

      // Matching UID succeeds without creating extra sessions
      const matchRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          Cookie: cookieA,
          [EXPECTED_FIREBASE_UID_HEADER]: 'uid-a',
        },
      });
      assert.equal(matchRes.status, 200);
      assert.equal(srv.sessions.size, 1);

      // Mismatched UID returns 401 SESSION_IDENTITY_MISMATCH
      const mismatchRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          Cookie: cookieA,
          [EXPECTED_FIREBASE_UID_HEADER]: 'uid-b',
        },
      });
      assert.equal(mismatchRes.status, 401);
      assert.equal(
        ((await mismatchRes.json()) as { code: string }).code,
        'SESSION_IDENTITY_MISMATCH',
      );

      // Bearer-only /api/auth/me with X-Expected-Firebase-Uid fails because no cookie session exists
      const bearerWithExpectedUid = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: {
          Authorization: 'Bearer token-a',
          [EXPECTED_FIREBASE_UID_HEADER]: 'uid-a',
        },
      });
      assert.equal(bearerWithExpectedUid.status, 401);
      assert.equal(
        ((await bearerWithExpectedUid.json()) as { code: string }).code,
        'SESSION_IDENTITY_MISMATCH',
      );
    } finally {
      await srv.close();
    }
  });

  it('17. POST /api/auth/session persists replacement before revoking old cookie and treats maintenance failure as non-fatal', async () => {
    const prodEnv = makeProdEnv();
    const customersByUid = makeCustomers();
    const sessions = new Map<string, CustomerSessionRow>();
    let nextId = 1;
    let failCreate = false;
    let failMaintain = false;
    const callOrder: string[] = [];

    const portalRouter = createPortalRouter({
      getEnv: () => prodEnv,
      verifyBearerToken: async (authHeader) => {
        if (authHeader === 'Bearer token-a') {
          return {
            uid: 'uid-a',
            email: 'a@saudi-biz.sa',
            email_verified: true,
          } as unknown as DecodedIdToken;
        }
        return null;
      },
      getCustomerByUid: async (uid) => customersByUid[uid] ?? null,
      upsertCustomerFromAuth: async (input) => ({
        customer: customersByUid[input.firebaseUid],
        isNewCustomer: false,
      }),
      getActiveRequestForCustomer: async () => null,
      createCustomerSession: async (input) => {
        callOrder.push('create');
        if (failCreate) {
          throw new Error('DB write error');
        }
        const row: CustomerSessionRow = {
          id: nextId++,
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
        callOrder.push('revoke');
        const row = sessions.get(sidHash);
        if (!row || row.customerId !== customerId || row.revokedAt !== null) return false;
        row.revokedAt = new Date();
        return true;
      },
      maintainCustomerSessions: async () => {
        callOrder.push('maintain');
        if (failMaintain) {
          throw new Error('Maintenance lock timeout');
        }
        return {
          deletedExpiredCount: 0,
          deletedOldRevokedCount: 0,
          revokedExcessActiveCount: 0,
          remainingActiveCount: 1,
        };
      },
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p2-replace-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');
    const app = await createApp({ isProduction: true, rootDir: tmpDir, portalRouter });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Initial login creates session 1
      const login1 = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      assert.equal(login1.status, 200);
      const { pair: cookie1, value: val1 } = extractCookieValue(
        login1.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHash1 = hashSessionId(decodeCookiePayload(val1).sid);

      // Failed replacement (503) MUST NOT revoke cookie1
      callOrder.length = 0;
      failCreate = true;
      const failedReplace = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
          Cookie: cookie1,
        },
      });
      assert.equal(failedReplace.status, 503);
      assert.deepEqual(callOrder, ['create']);
      assert.equal(sessions.get(sidHash1)!.revokedAt, null);

      const me1StillValid = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie1 },
      });
      assert.equal(me1StillValid.status, 200);

      // Successful replacement with failing maintenance still succeeds 200, sets cookie2, revokes cookie1 AFTER create
      callOrder.length = 0;
      failCreate = false;
      failMaintain = true;
      const replace2 = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-a',
          Origin: TRUSTED_ORIGIN,
          Cookie: cookie1,
        },
      });
      assert.equal(replace2.status, 200);
      assert.deepEqual(callOrder, ['create', 'revoke', 'maintain']);
      const { pair: cookie2 } = extractCookieValue(
        replace2.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      assert.ok(sessions.get(sidHash1)!.revokedAt !== null);

      const me2Valid = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie2 },
      });
      assert.equal(me2Valid.status, 200);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('18. Coordinator reuses valid cookie on restore/refreshSession without POST and coalesces concurrent same-UID syncs', async () => {
    const srv = await startSessionTestServer();
    try {
      const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
      let cookieJar = '';
      let getCount = 0;
      let postCount = 0;

      const browserFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        if (cookieJar) headers.set('Cookie', cookieJar);
        if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
          headers.set('Origin', TRUSTED_ORIGIN);
        }
        if (url.endsWith('/api/auth/me')) getCount += 1;
        if (url.endsWith('/api/auth/session')) postCount += 1;

        const res = await fetch(input, { ...init, headers });
        const setCookie = res.headers.getSetCookie().find((c) => c.startsWith(`${CUSTOMER_SESSION_COOKIE}=`));
        if (setCookie) {
          cookieJar = setCookie.split(';')[0];
        }
        return res;
      };

      const harness = makeCoordinatorHarness({
        fetchImpl: browserFetch,
        apiBaseUrl: srv.baseUrl,
        initialUser: userA,
      });

      // Concurrent explicit create calls coalesce into a single POST /api/auth/session
      await Promise.all([
        harness.coordinator.syncSessionForFirebaseUser(userA, 'create'),
        harness.coordinator.syncSessionForFirebaseUser(userA, 'create'),
      ]);
      assert.equal(postCount, 1);
      assert.equal(srv.sessions.size, 1);
      const firstCsrf = harness.getState().csrfToken;
      assert.ok(firstCsrf);

      // Page restoration ('restore') and refreshSession() hit GET /api/auth/me and create zero extra sessions
      await harness.coordinator.syncSessionForFirebaseUser(userA, 'restore');
      await harness.coordinator.refreshSession();
      assert.equal(getCount, 2);
      assert.equal(postCount, 1);
      assert.equal(srv.sessions.size, 1);
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-a');
      assert.equal(harness.getState().csrfToken, firstCsrf);
    } finally {
      await srv.close();
    }
  });

  it('19. Coordinator distinguishes expected GET 401 -> POST fallback from final POST 401 and fail-closed 503 paths', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    // Case A: Confirmed same-identity session encounters GET 401 -> fallback POST 200 without prematurely clearing
    {
      let stateObservedDuringPostAttempt: string | null = null;
      let mode: 'init' | 'get401-post200' = 'init';
      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith('/api/auth/me') && mode === 'get401-post200') {
            return new Response(
              JSON.stringify({ error: 'expired', code: 'SESSION_EXPIRED' }),
              { status: 401, headers: { 'Content-Type': 'application/json' } },
            );
          }
          if (url.endsWith('/api/auth/session')) {
            if (mode === 'get401-post200') {
              // Prior same-identity state must still be intact before POST completes
              stateObservedDuringPostAttempt = harness.getState().csrfToken;
            }
            return new Response(
              JSON.stringify({
                customer: customerA,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: mode === 'init' ? 'csrf-a1' : 'csrf-a2',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');
      assert.equal(harness.getState().csrfToken, 'csrf-a1');

      mode = 'get401-post200';
      await harness.coordinator.refreshSession();
      assert.equal(stateObservedDuringPostAttempt, 'csrf-a1');
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-a');
      assert.equal(harness.getState().csrfToken, 'csrf-a2');
      assert.equal(harness.getState().error, null);
    }

    // Case B: GET 401 followed by final POST 401 clears session state and fails closed
    {
      let postCalled = 0;
      const initHarness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith('/api/auth/me')) {
            return new Response(
              JSON.stringify({ error: 'expired', code: 'SESSION_EXPIRED' }),
              { status: 401, headers: { 'Content-Type': 'application/json' } },
            );
          }
          if (url.endsWith('/api/auth/session')) {
            postCalled += 1;
            if (postCalled === 1) {
              return new Response(
                JSON.stringify({
                  customer: customerA,
                  activeRequest: null,
                  isNewCustomer: false,
                  csrfToken: 'csrf-a1',
                }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
              );
            }
            return new Response(
              JSON.stringify({ error: 'انتهت صلاحية الرمز.', code: 'TOKEN_REVOKED' }),
              { status: 401, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      await initHarness.coordinator.syncSessionForFirebaseUser(userA, 'create');
      assert.equal(initHarness.getState().csrfToken, 'csrf-a1');

      await assert.rejects(
        () => initHarness.coordinator.refreshSession(),
        (err: unknown) =>
          err instanceof ApiResponseError && err.status === 401 && err.code === 'TOKEN_REVOKED',
      );
      assert.equal(postCalled, 2);
      assert.equal(initHarness.getState().authenticatedFirebaseUid, null);
      assert.equal(initHarness.getState().csrfToken, null);
      assert.equal(initHarness.getState().idToken, null);
      assert.equal(initHarness.getState().customer, null);
      assert.equal(initHarness.getState().error, 'انتهت صلاحية الرمز.');

      await assert.rejects(
        () => initHarness.coordinator.buildAuthenticatedHeaders(true, false, false),
        (err: unknown) =>
          err instanceof ApiResponseError &&
          err.status === 409 &&
          err.code === 'ACCOUNT_IDENTITY_MISMATCH',
      );
    }

    // Case C: GET 503 fails closed immediately without falling back to POST /api/auth/session
    {
      let postCallsOn503 = 0;
      let getCount = 0;
      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith('/api/auth/me')) {
            getCount += 1;
            return new Response(
              JSON.stringify({ error: 'DB unavailable', code: 'SESSION_VERIFICATION_UNAVAILABLE' }),
              { status: 503, headers: { 'Content-Type': 'application/json' } },
            );
          }
          if (url.endsWith('/api/auth/session')) {
            postCallsOn503 += 1;
            return new Response(
              JSON.stringify({
                customer: customerA,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: 'csrf-a1',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');
      assert.equal(harness.getState().csrfToken, 'csrf-a1');

      await assert.rejects(
        () => harness.coordinator.refreshSession(),
        (err: unknown) => err instanceof ApiResponseError && err.status === 503,
      );
      assert.equal(getCount, 1);
      assert.equal(postCallsOn503, 1);
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-a');
      assert.equal(harness.getState().csrfToken, 'csrf-a1');
    }
  });

  it('20. buildAuthenticatedHeaders enforces strict non-null Firebase UID equality and fails closed on null or mismatched UID', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const userB = makeFirebaseUser('uid-b', 'b@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    const harness = makeCoordinatorHarness({
      initialUser: userA,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            customer: customerA,
            activeRequest: null,
            isNewCustomer: false,
            csrfToken: 'csrf-a-strict',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');

    // 1. Matching Firebase UID and confirmed backend session succeeds with X-CSRF-Token (no Authorization)
    const matchedHeaders = await harness.coordinator.buildAuthenticatedHeaders(true, true, true);
    assert.deepEqual(matchedHeaders, {
      'X-CSRF-Token': 'csrf-a-strict',
      'Content-Type': 'application/json',
      'X-RaaS-Test-Mode': 'true',
    });

    // 2. Confirmed Customer A session, then auth.currentUser becomes null -> fails closed
    harness.setCurrentFirebaseUser(null);
    await assert.rejects(
      () => harness.coordinator.buildAuthenticatedHeaders(true, false, false),
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 409 &&
        err.code === 'ACCOUNT_IDENTITY_MISMATCH' &&
        err.message === ACCOUNT_IDENTITY_MISMATCH_MESSAGE,
    );

    // 3. Confirmed Customer A session, then auth.currentUser UID switches to Customer B -> fails closed
    harness.setCurrentFirebaseUser(userB);
    await assert.rejects(
      () => harness.coordinator.buildAuthenticatedHeaders(true, false, false),
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 409 &&
        err.code === 'ACCOUNT_IDENTITY_MISMATCH',
    );
  });

  it('21. Cross-account switch A -> B quarantines A immediately, never retains A on B 503, never calls logout, and recovers on B retry', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const userB = makeFirebaseUser('uid-b', 'b@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };
    const customerB: CustomerProfile = {
      id: 202,
      email: 'b@saudi-biz.sa',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    let bShouldFail503 = true;
    let logoutCalled = 0;

    const harness = makeCoordinatorHarness({
      initialUser: userA,
      fetchImpl: async (input, init) => {
        const url = String(input);
        const authHeader = new Headers(init?.headers).get('Authorization');
        if (url.endsWith('/api/auth/logout')) {
          logoutCalled += 1;
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-a') {
          return new Response(
            JSON.stringify({
              customer: customerA,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: 'csrf-a',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-b') {
          if (bShouldFail503) {
            return new Response(
              JSON.stringify({ error: 'تعذر حفظ الجلسة.', code: 'SESSION_PERSIST_FAILED' }),
              { status: 503, headers: { 'Content-Type': 'application/json' } },
            );
          }
          return new Response(
            JSON.stringify({
              customer: customerB,
              activeRequest: null,
              isNewCustomer: true,
              csrfToken: 'csrf-b',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');
    harness.setLastTestTrace({ endpoint: '/api/customer/requests' });
    assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-a');

    // Switch Firebase user to B and fail B's POST with 503
    harness.setCurrentFirebaseUser(userB);
    await assert.rejects(
      () => harness.coordinator.syncSessionForFirebaseUser(userB, 'create'),
      (err: unknown) => err instanceof ApiResponseError && err.status === 503,
    );

    assert.equal(logoutCalled, 0);
    assert.equal(harness.getState().authenticatedFirebaseUid, null);
    assert.equal(harness.getState().csrfToken, null);
    assert.equal(harness.getState().idToken, null);
    assert.equal(harness.getState().customer, null);
    assert.equal(harness.getState().lastTestTrace, null);
    assert.equal(harness.getState().error, 'تعذر حفظ الجلسة.');

    await assert.rejects(
      () => harness.coordinator.buildAuthenticatedHeaders(true, false, false),
      (err: unknown) => err instanceof ApiResponseError && err.code === 'ACCOUNT_IDENTITY_MISMATCH',
    );

    // Retry B once backend recovers -> establishes B cleanly
    bShouldFail503 = false;
    await harness.coordinator.syncSessionForFirebaseUser(userB, 'create');
    assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-b');
    assert.equal(harness.getState().csrfToken, 'csrf-b');
    assert.equal(harness.getState().customer?.id, 202);
    assert.equal(harness.getState().error, null);
  });

  it('22. Stale async responses (delayed POST 401, POST 503, GET 200, GET 401) never mutate newer Customer B state', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const userB = makeFirebaseUser('uid-b', 'b@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };
    const customerB: CustomerProfile = {
      id: 202,
      email: 'b@saudi-biz.sa',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    // Subcase A & B: A's delayed POST 401 and POST 503 arriving after B has authenticated
    for (const staleOutcome of [
      { status: 401, code: 'TOKEN_REVOKED', error: 'stale a 401' },
      { status: 503, code: 'SESSION_PERSIST_FAILED', error: 'stale a 503' },
    ]) {
      let releaseA!: (res: Response) => void;
      const aPostDeferred = new Promise<Response>((resolve) => {
        releaseA = resolve;
      });

      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input, init) => {
          const url = String(input);
          const authHeader = new Headers(init?.headers).get('Authorization');
          if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-a') {
            return aPostDeferred;
          }
          if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-b') {
            return new Response(
              JSON.stringify({
                customer: customerB,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: 'csrf-b-fresh',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      const syncAPromise = harness.coordinator.syncSessionForFirebaseUser(userA, 'create');
      // Wait one microtask for A's fetch to be dispatched
      await Promise.resolve();
      await Promise.resolve();

      // Firebase switches to B and B authenticates
      harness.setCurrentFirebaseUser(userB);
      const syncBPromise = harness.coordinator.syncSessionForFirebaseUser(userB, 'create');

      // Release A's stale HTTP response AFTER B started (simulating late arrival)
      releaseA(
        new Response(
          JSON.stringify({ error: staleOutcome.error, code: staleOutcome.code }),
          { status: staleOutcome.status, headers: { 'Content-Type': 'application/json' } },
        ),
      );

      await assert.rejects(
        () => syncAPromise,
        (err: unknown) => err instanceof ApiResponseError && err.code === 'STALE_SESSION_SYNC',
      );
      await syncBPromise;

      const stateAfter = harness.getState();
      assert.equal(stateAfter.authenticatedFirebaseUid, 'uid-b');
      assert.equal(stateAfter.csrfToken, 'csrf-b-fresh');
      assert.equal(stateAfter.idToken, 'token-b');
      assert.equal(stateAfter.customer?.id, 202);
      assert.equal(stateAfter.error, null);

      const headers = await harness.coordinator.buildAuthenticatedHeaders(true, false, false);
      assert.equal(headers['X-CSRF-Token'], 'csrf-b-fresh');
    }

    // Subcase C: A's delayed GET 200 arriving after Firebase switched to B (both pre-B-sync and post-B-sync)
    {
      let releaseAGet!: (res: Response) => void;
      const aGetDeferred = new Promise<Response>((resolve) => {
        releaseAGet = resolve;
      });
      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith('/api/auth/me')) {
            return aGetDeferred;
          }
          if (url.endsWith('/api/auth/session')) {
            return new Response(
              JSON.stringify({
                customer: customerB,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: 'csrf-b-200',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      const restoreAPromise = harness.coordinator.syncSessionForFirebaseUser(userA, 'restore');
      await Promise.resolve();

      // Switch Firebase user to B BEFORE A's GET 200 returns
      harness.setCurrentFirebaseUser(userB);
      releaseAGet(
        new Response(
          JSON.stringify({
            customer: customerA,
            activeRequest: null,
            isNewCustomer: false,
            csrfToken: 'csrf-a-stale',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

      await assert.rejects(
        () => restoreAPromise,
        (err: unknown) => err instanceof ApiResponseError && err.code === 'STALE_SESSION_SYNC',
      );
      assert.equal(harness.getState().authenticatedFirebaseUid, null);
      assert.equal(harness.getState().csrfToken, null);
      assert.equal(harness.getState().customer, null);

      await harness.coordinator.syncSessionForFirebaseUser(userB, 'create');
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-b');
      assert.equal(harness.getState().csrfToken, 'csrf-b-200');
      assert.equal(harness.getState().customer?.id, 202);
      assert.equal(harness.getState().error, null);
    }

    // Subcase D: A's delayed GET 401 after Firebase switched to B never triggers fallback POST for A
    {
      let releaseAGet401!: (res: Response) => void;
      const aGetDeferred = new Promise<Response>((resolve) => {
        releaseAGet401 = resolve;
      });
      const postAuthHeaders: string[] = [];

      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input, init) => {
          const url = String(input);
          if (url.endsWith('/api/auth/me')) {
            return aGetDeferred;
          }
          if (url.endsWith('/api/auth/session')) {
            postAuthHeaders.push(new Headers(init?.headers).get('Authorization') ?? '');
            return new Response(
              JSON.stringify({
                customer: customerB,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: 'csrf-b-only',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      const restoreAPromise = harness.coordinator.syncSessionForFirebaseUser(userA, 'restore');
      await Promise.resolve();

      harness.setCurrentFirebaseUser(userB);
      const syncBPromise = harness.coordinator.syncSessionForFirebaseUser(userB, 'create');

      releaseAGet401(
        new Response(JSON.stringify({ error: 'expired', code: 'SESSION_EXPIRED' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

      await assert.rejects(
        () => restoreAPromise,
        (err: unknown) => err instanceof ApiResponseError && err.code === 'STALE_SESSION_SYNC',
      );
      await syncBPromise;

      assert.deepEqual(postAuthHeaders, ['Bearer token-b']);
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-b');
      assert.equal(harness.getState().csrfToken, 'csrf-b-only');
      assert.equal(harness.getState().error, null);
    }
  });

  it('23. Web Locks fail closed (428 BROWSER_LOCK_UNAVAILABLE) when unavailable in browser and serialize non-reentrantly across operations', async () => {
    // 1. Missing navigator.locks in browser runtime -> 428 BROWSER_LOCK_UNAVAILABLE
    await assert.rejects(
      () => withBrowserAuthLock(async () => 'ok', { hasWindow: true, locks: null }),
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 428 &&
        err.code === 'BROWSER_LOCK_UNAVAILABLE' &&
        err.message === BROWSER_LOCK_UNAVAILABLE_MESSAGE,
    );

    // 2. LockManager throwing SecurityError -> 428 BROWSER_LOCK_UNAVAILABLE
    await assert.rejects(
      () =>
        withBrowserAuthLock(async () => 'ok', {
          hasWindow: true,
          locks: {
            request: async () => {
              throw new DOMException('Locks disabled in opaque origin', 'SecurityError');
            },
          },
        }),
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 428 &&
        err.code === 'BROWSER_LOCK_UNAVAILABLE',
    );

    // 3. Error thrown inside callback is preserved, not converted into BROWSER_LOCK_UNAVAILABLE
    const nonReentrantLock = createNonReentrantLockManager();
    await assert.rejects(
      () =>
        withBrowserAuthLock(
          async () => {
            throw new ApiResponseError('DB down', 503, 'SESSION_PERSIST_FAILED');
          },
          { hasWindow: true, locks: nonReentrantLock },
        ),
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 503 &&
        err.code === 'SESSION_PERSIST_FAILED',
    );

    // 4. Two independent coordinators sharing the same non-reentrant LockManager (two tabs) serialize login + logout cleanly
    const srv = await startSessionTestServer();
    try {
      const sharedLock = createNonReentrantLockManager();
      const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
      let sharedCookie = '';

      const makeTabFetch = (): typeof fetch => async (input, init) => {
        const headers = new Headers(init?.headers);
        if (sharedCookie) headers.set('Cookie', sharedCookie);
        if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
          headers.set('Origin', TRUSTED_ORIGIN);
        }
        const res = await fetch(input, { ...init, headers });
        const setCookie = res.headers.getSetCookie().find((c) => c.startsWith(`${CUSTOMER_SESSION_COOKIE}=`));
        if (setCookie) sharedCookie = setCookie.split(';')[0];
        return res;
      };

      const tab1 = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: makeTabFetch(),
        apiBaseUrl: srv.baseUrl,
        acquireBrowserAuthLock: (task) => withBrowserAuthLock(task, { hasWindow: true, locks: sharedLock }),
      });
      const tab2 = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: makeTabFetch(),
        apiBaseUrl: srv.baseUrl,
        acquireBrowserAuthLock: (task) => withBrowserAuthLock(task, { hasWindow: true, locks: sharedLock }),
      });

      await Promise.all([
        tab1.coordinator.syncSessionForFirebaseUser(userA, 'create'),
        tab2.coordinator.syncSessionForFirebaseUser(userA, 'restore'),
      ]);

      assert.equal(sharedLock.getMaxConcurrent(), 1);
      assert.equal(sharedLock.getAcquireCount(), 2);

      // Logout acquires lock once cleanly without deadlock
      await tab1.coordinator.logout();
      assert.equal(sharedLock.getMaxConcurrent(), 1);
      assert.equal(sharedLock.getAcquireCount(), 3);
      assert.equal(tab1.getState().authenticatedFirebaseUid, null);
      assert.equal(tab1.getState().signOutCalls, 1);
    } finally {
      await srv.close();
    }
  });

  it('24. Cross-customer cookieA + tokenB replacement preserves A on 503 persist failure and revokes A after B persists', async () => {
    const prodEnv = makeProdEnv();
    const customersByUid = makeCustomers();
    const sessions = new Map<string, CustomerSessionRow>();
    let nextId = 1;
    let failCreate = false;
    const callOrder: string[] = [];

    const portalRouter = createPortalRouter({
      getEnv: () => prodEnv,
      verifyBearerToken: async (authHeader) => {
        if (authHeader === 'Bearer token-a') {
          return {
            uid: 'uid-a',
            email: 'a@saudi-biz.sa',
            email_verified: true,
          } as unknown as DecodedIdToken;
        }
        if (authHeader === 'Bearer token-b') {
          return {
            uid: 'uid-b',
            email: 'b@saudi-biz.sa',
            email_verified: true,
          } as unknown as DecodedIdToken;
        }
        return null;
      },
      getCustomerByUid: async (uid) => customersByUid[uid] ?? null,
      upsertCustomerFromAuth: async (input) => ({
        customer: customersByUid[input.firebaseUid],
        isNewCustomer: false,
      }),
      getActiveRequestForCustomer: async () => null,
      createCustomerSession: async (input) => {
        callOrder.push('create');
        if (failCreate) {
          throw new Error('DB insert failed');
        }
        const row: CustomerSessionRow = {
          id: nextId++,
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
        callOrder.push('revoke');
        const row = sessions.get(sidHash);
        if (!row || row.customerId !== customerId || row.revokedAt !== null) return false;
        row.revokedAt = new Date();
        return true;
      },
      maintainCustomerSessions: async () => {
        callOrder.push('maintain');
        return {
          deletedExpiredCount: 0,
          deletedOldRevokedCount: 0,
          revokedExcessActiveCount: 0,
          remainingActiveCount: 1,
        };
      },
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p2-cross-replace-'));
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');
    const app = await createApp({ isProduction: true, rootDir: tmpDir, portalRouter });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Customer A signs in
      const loginA = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { Authorization: 'Bearer token-a', Origin: TRUSTED_ORIGIN },
      });
      assert.equal(loginA.status, 200);
      const { pair: cookieA, value: valA } = extractCookieValue(
        loginA.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );
      const sidHashA = hashSessionId(decodeCookiePayload(valA).sid);

      // Customer B attempts replacement with cookieA while persistence fails (503) -> A remains valid
      callOrder.length = 0;
      failCreate = true;
      const failedB = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-b',
          Origin: TRUSTED_ORIGIN,
          Cookie: cookieA,
        },
      });
      assert.equal(failedB.status, 503);
      assert.deepEqual(callOrder, ['create']);
      assert.equal(sessions.get(sidHashA)!.revokedAt, null);

      const meAStillValid = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookieA, [EXPECTED_FIREBASE_UID_HEADER]: 'uid-a' },
      });
      assert.equal(meAStillValid.status, 200);

      // Customer B retries with cookieA and succeeds -> A is revoked after B persists, B cookie works
      callOrder.length = 0;
      failCreate = false;
      const successB = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token-b',
          Origin: TRUSTED_ORIGIN,
          Cookie: cookieA,
        },
      });
      assert.equal(successB.status, 200);
      assert.deepEqual(callOrder, ['create', 'revoke', 'maintain']);
      assert.ok(sessions.get(sidHashA)!.revokedAt !== null);
      const { pair: cookieB } = extractCookieValue(
        successB.headers.getSetCookie(),
        CUSTOMER_SESSION_COOKIE,
      );

      const meARevoked = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookieA },
      });
      assert.equal(meARevoked.status, 401);
      assert.equal(((await meARevoked.json()) as { code: string }).code, 'SESSION_REVOKED');

      const meBValid = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: cookieB, [EXPECTED_FIREBASE_UID_HEADER]: 'uid-b' },
      });
      assert.equal(meBValid.status, 200);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('25. Logout racing with concurrent restore does not coalesce restore onto logout and skips signOutFirebase', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    const callOrder: string[] = [];
    let releaseLogout!: (res: Response) => void;
    const logoutDeferred = new Promise<Response>((resolve) => {
      releaseLogout = resolve;
    });
    let sessionVersion = 0;

    const harness = makeCoordinatorHarness({
      initialUser: userA,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/auth/session')) {
          sessionVersion += 1;
          callOrder.push(`post-${sessionVersion}`);
          return new Response(
            JSON.stringify({
              customer: customerA,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: `csrf-a-${sessionVersion}`,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/auth/logout')) {
          callOrder.push('logout-start');
          return logoutDeferred;
        }
        if (url.endsWith('/api/auth/me')) {
          callOrder.push('get-me');
          return new Response(
            JSON.stringify({ error: 'revoked', code: 'SESSION_REVOKED' }),
            { status: 401, headers: { 'Content-Type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');
    assert.equal(harness.getState().csrfToken, 'csrf-a-1');

    // Start logout (hold server response in flight), then immediately trigger concurrent restore
    const logoutPromise = harness.coordinator.logout();
    await Promise.resolve();
    const restorePromise = harness.coordinator.refreshSession();

    // Release logout 200 after restore has queued
    releaseLogout(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await Promise.all([logoutPromise, restorePromise]);

    // Restore waited for logout to settle, did not reuse csrf-a-1, and logout did not call signOutFirebase
    assert.equal(harness.getState().signOutCalls, 0);
    assert.deepEqual(callOrder, ['post-1', 'logout-start', 'get-me', 'post-2']);
    assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-a');
    assert.equal(harness.getState().csrfToken, 'csrf-a-2');
    assert.equal(harness.getState().error, null);
  });

  it('26. Logout racing with newer Customer B sign-in never signs out B and lets B establish cleanly', async () => {
    const userA = makeFirebaseUser('uid-a', 'a@saudi-biz.sa');
    const userB = makeFirebaseUser('uid-b', 'b@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };
    const customerB: CustomerProfile = {
      id: 202,
      email: 'b@saudi-biz.sa',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    for (const logoutOutcome of [
      { status: 200, body: { ok: true } },
      { status: 503, body: { error: 'DB unavailable', code: 'SESSION_REVOCATION_FAILED' } },
    ]) {
      let releaseLogout!: (res: Response) => void;
      const logoutDeferred = new Promise<Response>((resolve) => {
        releaseLogout = resolve;
      });
      const events: string[] = [];

      const harness = makeCoordinatorHarness({
        initialUser: userA,
        fetchImpl: async (input, init) => {
          const url = String(input);
          const authHeader = new Headers(init?.headers).get('Authorization');
          if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-a') {
            events.push('post-a');
            return new Response(
              JSON.stringify({
                customer: customerA,
                activeRequest: null,
                isNewCustomer: false,
                csrfToken: 'csrf-a',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          if (url.endsWith('/api/auth/logout')) {
            events.push('logout-post');
            return logoutDeferred;
          }
          if (url.endsWith('/api/auth/session') && authHeader === 'Bearer token-b') {
            events.push('post-b');
            return new Response(
              JSON.stringify({
                customer: customerB,
                activeRequest: null,
                isNewCustomer: true,
                csrfToken: 'csrf-b-clean',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          throw new Error(`Unexpected URL: ${url}`);
        },
      });

      await harness.coordinator.syncSessionForFirebaseUser(userA, 'create');

      // Start A's logout (holds network in flight)
      const logoutPromise = harness.coordinator.logout();
      await Promise.resolve();

      // Customer B signs in while A's logout is in flight
      harness.setCurrentFirebaseUser(userB);
      const syncBPromise = harness.coordinator.syncSessionForFirebaseUser(userB, 'create');

      releaseLogout(
        new Response(JSON.stringify(logoutOutcome.body), {
          status: logoutOutcome.status,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

      await Promise.all([logoutPromise, syncBPromise]);

      assert.equal(harness.getState().signOutCalls, 0);
      assert.deepEqual(events, ['post-a', 'logout-post', 'post-b']);
      assert.equal(harness.getState().currentFirebaseUser?.uid, 'uid-b');
      assert.equal(harness.getState().authenticatedFirebaseUid, 'uid-b');
      assert.equal(harness.getState().csrfToken, 'csrf-b-clean');
      assert.equal(harness.getState().customer?.id, 202);
      assert.equal(harness.getState().error, null);
    }
  });

  it('27. Quarantines cookie-restored anonymous state before B sync and propagates rejected in-flight sync from buildAuthenticatedHeaders', async () => {
    const userB = makeFirebaseUser('uid-b', 'b@saudi-biz.sa');
    const customerA: CustomerProfile = {
      id: 101,
      email: 'a@saudi-biz.sa',
      displayName: 'عميل أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };
    const customerB: CustomerProfile = {
      id: 202,
      email: 'b@saudi-biz.sa',
      displayName: 'عميل ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: '2026-11-24T00:00:00.000Z',
      lastLoginAt: '2026-11-24T00:00:00.000Z',
    };

    let releaseBPost!: (res: Response) => void;
    let bPostDeferred = new Promise<Response>((resolve) => {
      releaseBPost = resolve;
    });
    let bShouldSucceed = false;

    const harness = makeCoordinatorHarness({
      initialUser: null,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/auth/me')) {
          return new Response(
            JSON.stringify({
              customer: customerA,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: 'csrf-a-cookie-only',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.endsWith('/api/auth/session')) {
          if (!bShouldSucceed) {
            return bPostDeferred;
          }
          return new Response(
            JSON.stringify({
              customer: customerB,
              activeRequest: null,
              isNewCustomer: false,
              csrfToken: 'csrf-b-ready',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    // Restore Customer A from cookie while Firebase currentUser is null (authenticatedFirebaseUid = null)
    await harness.coordinator.restoreSessionFromCookie();
    harness.setLastTestTrace({ endpoint: '/api/customer/requests' });
    assert.equal(harness.getState().customer?.id, 101);
    assert.equal(harness.getState().csrfToken, 'csrf-a-cookie-only');
    assert.equal(harness.getState().authenticatedFirebaseUid, null);

    // Switch to Customer B and start sync; quarantine must happen immediately BEFORE network response arrives
    harness.setCurrentFirebaseUser(userB);
    const syncBPromise = harness.coordinator.syncSessionForFirebaseUser(userB, 'create');
    assert.equal(harness.getState().customer, null);
    assert.equal(harness.getState().csrfToken, null);
    assert.equal(harness.getState().lastTestTrace, null);

    // Pending write waits for in-flight B sync and propagates its 503 rejection (never swallowed)
    const headersPromise = harness.coordinator.buildAuthenticatedHeaders(true, false, false);
    releaseBPost(
      new Response(
        JSON.stringify({ error: 'تعذر حفظ الجلسة.', code: 'SESSION_PERSIST_FAILED' }),
        { status: 503, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    await assert.rejects(
      () => syncBPromise,
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 503 &&
        err.code === 'SESSION_PERSIST_FAILED',
    );
    await assert.rejects(
      () => headersPromise,
      (err: unknown) =>
        err instanceof ApiResponseError &&
        err.status === 503 &&
        err.code === 'SESSION_PERSIST_FAILED',
    );
    assert.equal(harness.getState().customer, null);
    assert.equal(harness.getState().csrfToken, null);

    // Subsequent retry succeeds cleanly
    bShouldSucceed = true;
    await harness.coordinator.syncSessionForFirebaseUser(userB, 'create');
    const headers = await harness.coordinator.buildAuthenticatedHeaders(true, false, false);
    assert.equal(headers['X-CSRF-Token'], 'csrf-b-ready');
  });
});



