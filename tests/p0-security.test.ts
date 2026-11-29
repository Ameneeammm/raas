import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import express from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { createApp, startServer } from '../server.ts';
import { createRequireCustomerAuth, type CustomerAuthRequest } from '../src/auth/middleware.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
  createCsrfToken,
  getSessionSecret,
  signCustomerSession,
} from '../src/auth/session.ts';
import { validateServerEnv } from '../src/config/env.ts';
import type { CustomerRow, CustomerSessionRow } from '../src/db/schema.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';

const TRUSTED_ORIGIN = 'https://raas.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex'); // 64 hex chars (32 bytes)

function createTempBuildDir(withIndexHtml: boolean): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p0-test-'));
  if (withIndexHtml) {
    const distDir = path.join(tmpDir, 'dist');
    fs.mkdirSync(distDir, { recursive: true });
    fs.writeFileSync(path.join(distDir, 'index.html'), '<!doctype html><html></html>', 'utf8');
  }
  return tmpDir;
}

function makeProdEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const base: NodeJS.ProcessEnv = {
    NODE_ENV: 'production',
    PORT: '0',
    SQL_HOST: '/cloudsql/test-instance',
    SQL_DB_NAME: 'raas_db',
    SQL_USER: 'raas_app',
    SQL_PASSWORD: 'super-secret-db-password-value',
    APP_URL: TRUSTED_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
  };
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) {
      delete base[k];
    } else {
      base[k] = v;
    }
  }
  return base;
}

function makeCustomerFixture(): CustomerRow {
  const now = new Date('2026-11-24T00:00:00.000Z');
  return {
    id: 42,
    firebaseUid: 'firebase-uid-42',
    email: 'founder@saudi-biz.sa',
    displayName: 'أحمد العتيبي',
    photoUrl: null,
    locale: 'ar-SA',
    createdAt: now,
    updatedAt: now,
    lastLoginAt: now,
  };
}

function extractCookiePair(setCookieHeaders: string[], cookieName: string): string {
  const matched = setCookieHeaders.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  return matched.split(';')[0];
}

async function startTestHttpServer(prodEnv: NodeJS.ProcessEnv) {
  const customer = makeCustomerFixture();
  const sessionStore = new Map<string, CustomerSessionRow>();
  let nextSessionId = 1;

  const portalDeps = {
    getEnv: () => prodEnv,
    verifyBearerToken: async (authHeader: string | undefined): Promise<DecodedIdToken | null> => {
      if (authHeader !== 'Bearer valid-firebase-id-token') {
        return null;
      }
      return {
        uid: customer.firebaseUid,
        email: customer.email,
        email_verified: true,
        name: customer.displayName ?? undefined,
      } as unknown as DecodedIdToken;
    },
    getCustomerByUid: async (uid: string) => (uid === customer.firebaseUid ? customer : null),
    upsertCustomerFromAuth: async () => ({ customer, isNewCustomer: false }),
    getActiveRequestForCustomer: async () => null,
    createCustomerSession: async (input: {
      customerId: number;
      sidHash: string;
      createdAt: Date;
      expiresAt: Date;
    }): Promise<CustomerSessionRow> => {
      const row: CustomerSessionRow = {
        id: nextSessionId++,
        customerId: input.customerId,
        sidHash: input.sidHash,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
        revokedAt: null,
      };
      sessionStore.set(input.sidHash, row);
      return row;
    },
    findCustomerSessionByHash: async (sidHash: string) => sessionStore.get(sidHash) ?? null,
    revokeCustomerSessionByHash: async (sidHash: string, customerId: number) => {
      const existing = sessionStore.get(sidHash);
      if (!existing || existing.customerId !== customerId || existing.revokedAt !== null) {
        return false;
      }
      existing.revokedAt = new Date();
      return true;
    },
  };

  const portalRouter = createPortalRouter(portalDeps);
  const requireCustomerAuth = createRequireCustomerAuth(portalDeps);

  // Mount a minimal test mutation route protected by the exact production requireCustomerAuth middleware
  // to verify CSRF and Origin enforcement on cookie-authenticated POST mutations without adding Phase 1 routes.
  const testMutationRouter = express.Router();
  testMutationRouter.post('/_test/mutation', requireCustomerAuth, (req: CustomerAuthRequest, res) => {
    res.status(200).json({ ok: true, customerId: req.customer?.id });
  });

  const tmpDir = createTempBuildDir(true);
  const app = await createApp({
    isProduction: true,
    rootDir: tmpDir,
    portalRouter,
    extraApiRouter: testMutationRouter,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    customer,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

describe('Phase 0 P0 Security — Production Environment & Startup Validation', () => {
  const cleanupDirs: string[] = [];

  afterEach(() => {
    while (cleanupDirs.length > 0) {
      const dir = cleanupDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('1. Production startup fails when SESSION_SECRET is missing (and never falls back to ephemeral secret)', async () => {
    const tmpDir = createTempBuildDir(true);
    cleanupDirs.push(tmpDir);
    const env = makeProdEnv({ SESSION_SECRET: undefined });

    await assert.rejects(
      () => startServer({ env, rootDir: tmpDir }),
      /SESSION_SECRET/,
    );
    assert.throws(() => getSessionSecret(env), /SESSION_SECRET/);
  });

  it('2. Production startup fails when SESSION_SECRET is too weak (short, 16-byte hex, or low entropy) and never leaks secret value', async () => {
    const tmpDir = createTempBuildDir(true);
    cleanupDirs.push(tmpDir);

    const weakSecrets = [
      'short-secret',
      'a1b2c3d4e5f60718293a4b5c6d7e8f90', // 32 hex chars = only 16 bytes
      'a'.repeat(64), // low entropy
    ];

    for (const weak of weakSecrets) {
      const env = makeProdEnv({ SESSION_SECRET: weak });
      await assert.rejects(
        () => startServer({ env, rootDir: tmpDir }),
        (err: Error) => {
          assert.match(err.message, /SESSION_SECRET/);
          assert.equal(err.message.includes(weak), false);
          return true;
        },
      );
    }
  });

  it('3. Production startup fails when required database variables are missing', async () => {
    const tmpDir = createTempBuildDir(true);
    cleanupDirs.push(tmpDir);

    for (const missingKey of ['SQL_HOST', 'SQL_DB_NAME', 'SQL_USER', 'SQL_PASSWORD']) {
      const env = makeProdEnv({ [missingKey]: undefined });
      await assert.rejects(
        () => startServer({ env, rootDir: tmpDir }),
        (err: Error) => {
          assert.ok(err.message.includes(missingKey));
          assert.equal(err.message.includes('super-secret-db-password-value'), false);
          return true;
        },
      );
    }
  });

  it('4. Production startup fails when APP_URL is missing, invalid, or non-HTTPS', async () => {
    const tmpDir = createTempBuildDir(true);
    cleanupDirs.push(tmpDir);

    for (const badUrl of [undefined, 'not-a-url', 'http://raas.example.sa']) {
      const env = makeProdEnv({ APP_URL: badUrl });
      await assert.rejects(
        () => startServer({ env, rootDir: tmpDir }),
        /APP_URL/,
      );
    }
  });

  it('5. Production startup fails if production build dist/index.html is missing', async () => {
    const tmpDir = createTempBuildDir(false);
    cleanupDirs.push(tmpDir);
    const env = makeProdEnv();

    await assert.rejects(
      () => startServer({ env, rootDir: tmpDir }),
      /dist\/index\.html/,
    );
  });

  it('Succeeds validation and startup with strong 64-char hex SESSION_SECRET, HTTPS APP_URL, DB vars, and dist/index.html', async () => {
    const tmpDir = createTempBuildDir(true);
    cleanupDirs.push(tmpDir);
    const env = makeProdEnv();

    const validated = validateServerEnv({ env, rootDir: tmpDir });
    assert.equal(validated.isProduction, true);
    assert.equal(validated.trustedOrigin, TRUSTED_ORIGIN);
    assert.equal(validated.sessionSecretConfigured, true);

    const running = await startServer({ env, rootDir: tmpDir });
    await running.close();
  });
});

describe('Phase 0 P0 Security — CSRF, Same-Origin & Customer Auth Flow', () => {
  it('6-12. Enforces Origin/Referer, blocks forged X-Forwarded-Host, validates session-bound CSRF token, and preserves Sign-In & Logout', async () => {
    const prodEnv = makeProdEnv();
    const srv = await startTestHttpServer(prodEnv);

    try {
      // 11a. Normal Google Sign-In Bearer-token exchange succeeds from trusted Origin
      const sessionRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer valid-firebase-id-token',
          Origin: TRUSTED_ORIGIN,
          'Content-Type': 'application/json',
        },
      });
      assert.equal(sessionRes.status, 200);
      const setCookies = sessionRes.headers.getSetCookie();
      const sessionCookie = extractCookiePair(setCookies, CUSTOMER_SESSION_COOKIE);
      const rawCookieHeader = setCookies.find((c) => c.startsWith(`${CUSTOMER_SESSION_COOKIE}=`))!;
      assert.match(rawCookieHeader, /HttpOnly/i);
      assert.match(rawCookieHeader, /Secure/i);
      assert.match(rawCookieHeader, /SameSite=None/i);
      assert.match(rawCookieHeader, /Partitioned/i);

      const sessionJson = (await sessionRes.json()) as {
        customer: { id: number; email: string };
        csrfToken: string;
      };
      assert.equal(sessionJson.customer.id, srv.customer.id);
      assert.ok(sessionJson.csrfToken && sessionJson.csrfToken.length >= 32);

      // 11b. Customer session restoration (/api/auth/me) works via cookie and returns matching CSRF token
      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        method: 'GET',
        headers: {
          Cookie: sessionCookie,
        },
      });
      assert.equal(meRes.status, 200);
      const meJson = (await meRes.json()) as {
        customer: { id: number };
        csrfToken: string;
      };
      assert.equal(meJson.customer.id, srv.customer.id);
      assert.equal(meJson.csrfToken, sessionJson.csrfToken);

      // 6. Valid same-origin cookie-authenticated mutation passes CSRF validation
      const validMutationRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(validMutationRes.status, 200);
      assert.deepEqual(await validMutationRes.json(), { ok: true, customerId: srv.customer.id });

      // 6b. Valid Referer fallback when Origin is absent passes CSRF validation
      const refererMutationRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Referer: `${TRUSTED_ORIGIN}/dashboard`,
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(refererMutationRes.status, 200);

      // 7. Foreign Origin is rejected
      const foreignOriginRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: 'https://evil-attacker.example',
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(foreignOriginRes.status, 403);
      assert.equal(((await foreignOriginRes.json()) as { code: string }).code, 'ORIGIN_MISMATCH');

      // 8. Forged X-Forwarded-Host cannot bypass origin validation (even with X-Requested-With)
      const forgedHostRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: 'https://evil-attacker.example',
          'X-Forwarded-Host': 'evil-attacker.example',
          'X-Requested-With': 'XMLHttpRequest',
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(forgedHostRes.status, 403);
      assert.equal(((await forgedHostRes.json()) as { code: string }).code, 'ORIGIN_MISMATCH');

      // 9. Missing Origin and Referer are rejected in production (even with X-Requested-With)
      const missingHeadersRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          'X-Requested-With': 'XMLHttpRequest',
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(missingHeadersRes.status, 403);
      assert.equal(((await missingHeadersRes.json()) as { code: string }).code, 'ORIGIN_MISMATCH');

      // 10a. Missing CSRF token is rejected on cookie-authenticated mutation
      const missingCsrfRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(missingCsrfRes.status, 403);
      assert.equal(((await missingCsrfRes.json()) as { code: string }).code, 'CSRF_TOKEN_INVALID');

      // 10b. Invalid or cross-session CSRF token is rejected
      const otherSession = signCustomerSession(srv.customer.firebaseUid, srv.customer.id, prodEnv);
      const otherCsrf = createCsrfToken(otherSession.payload, prodEnv);
      const invalidCsrfRes = await fetch(`${srv.baseUrl}/api/_test/mutation`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: otherCsrf,
        },
      });
      assert.equal(invalidCsrfRes.status, 403);
      assert.equal(((await invalidCsrfRes.json()) as { code: string }).code, 'CSRF_TOKEN_INVALID');

      // 10c. Logout also rejects missing/invalid CSRF token and foreign origins
      const logoutNoCsrfRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(logoutNoCsrfRes.status, 403);
      assert.equal(((await logoutNoCsrfRes.json()) as { code: string }).code, 'CSRF_TOKEN_INVALID');

      const logoutForeignRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: 'https://evil-attacker.example',
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(logoutForeignRes.status, 403);

      // 12. Normal logout succeeds with trusted Origin + session cookie + valid X-CSRF-Token
      const logoutValidRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: sessionJson.csrfToken,
        },
      });
      assert.equal(logoutValidRes.status, 200);
      assert.deepEqual(await logoutValidRes.json(), { ok: true });
      const clearedCookie = logoutValidRes.headers
        .getSetCookie()
        .find((c) => c.startsWith(`${CUSTOMER_SESSION_COOKIE}=`));
      assert.ok(clearedCookie);
      assert.match(clearedCookie, /Expires=Thu, 01 Jan 1970/i);
    } finally {
      await srv.close();
    }
  });
});
