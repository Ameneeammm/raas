import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { eq, inArray } from 'drizzle-orm';
import { createApp } from '../server.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
} from '../src/auth/session.ts';
import {
  evaluateTestMode,
  PROD_DB_NAME,
  REQUIRED_DEV_DB_NAME,
  TEST_MODE_BANNER_TEXT,
  TEST_MODE_HEADER_NAME,
  type TestModeEvaluation,
} from '../src/config/testMode.ts';
import { db, pool } from '../src/db/index.ts';
import {
  getActiveRequestForCustomer,
  upsertCustomerFromAuth,
} from '../src/db/repositories/customerRepo.ts';
import {
  createCustomerSessionRecord,
  maintainCustomerSessions,
  MAX_ACTIVE_SESSIONS_PER_CUSTOMER,
} from '../src/db/repositories/customerSessionRepo.ts';
import {
  cancelCustomerProfileRequest,
  createCustomerProfileRequest,
  DuplicateActiveRequestError,
  getProfileRequestByIdForCustomer,
} from '../src/db/repositories/profileRequestRepo.ts';
import {
  customers,
  customerSessions,
  type CustomerRow,
  type CustomerSessionRow,
  type ProfileRequestRow,
} from '../src/db/schema.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';
import { FICTIONAL_TEST_BUSINESS_PRESET } from '../src/shared/contracts.ts';

const DEV_ORIGIN = 'https://dev-preview.example.sa';
const PROD_ORIGIN = 'https://raas.example.sa';
const STRONG_HEX_SECRET = crypto.randomBytes(32).toString('hex');

function makeDevTestEnv(overrides: Partial<NodeJS.ProcessEnv> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'development',
    PORT: '0',
    SQL_HOST: '/cloudsql/test-instance',
    SQL_DB_NAME: REQUIRED_DEV_DB_NAME,
    SQL_USER: 'ai_studio_app_user',
    SQL_PASSWORD: 'dev-test-password',
    APP_URL: DEV_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
    ENABLE_TEST_MODE: 'true',
    ...overrides,
  };
}

function makeProdTestEnv(overrides: Partial<NodeJS.ProcessEnv> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    PORT: '0',
    SQL_HOST: '/cloudsql/prod-instance',
    SQL_DB_NAME: PROD_DB_NAME,
    SQL_USER: 'ai_studio_app_user',
    SQL_PASSWORD: 'prod-test-password',
    APP_URL: PROD_ORIGIN,
    SESSION_SECRET: STRONG_HEX_SECRET,
    ENABLE_TEST_MODE: 'false',
    ...overrides,
  };
}

function makeCustomers(): Record<string, CustomerRow> {
  const now = new Date('2026-11-26T00:00:00.000Z');
  return {
    'test-uid-a': {
      id: 501,
      firebaseUid: 'test-uid-a',
      email: 'test-a@example.invalid',
      displayName: 'عميل اختباري أ',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    },
    'test-uid-b': {
      id: 502,
      firebaseUid: 'test-uid-b',
      email: 'test-b@example.invalid',
      displayName: 'عميل اختباري ب',
      photoUrl: null,
      locale: 'ar-SA',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: now,
    },
  };
}

function extractCookiePair(setCookies: string[], cookieName: string): string {
  const matched = setCookies.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(matched, `Expected Set-Cookie for ${cookieName}`);
  return matched.split(';')[0];
}

interface TestModeServerOptions {
  env: NodeJS.ProcessEnv;
  actualDbName: string;
}

async function startTestModeHttpServer(options: TestModeServerOptions) {
  const customersByUid = makeCustomers();
  const sessions = new Map<string, CustomerSessionRow>();
  const requests: ProfileRequestRow[] = [];
  let nextSessionId = 1;
  let nextRequestId = 1;

  const portalRouter = createPortalRouter({
    getEnv: () => options.env,
    evaluateTestMode: (): Promise<TestModeEvaluation> =>
      evaluateTestMode({
        env: options.env,
        queryCurrentDatabase: async () => options.actualDbName,
      }),
    verifyBearerToken: async (authHeader): Promise<DecodedIdToken | null> => {
      if (authHeader === 'Bearer token-test-a') {
        return {
          uid: 'test-uid-a',
          email: 'test-a@example.invalid',
          email_verified: true,
        } as unknown as DecodedIdToken;
      }
      if (authHeader === 'Bearer token-test-b') {
        return {
          uid: 'test-uid-b',
          email: 'test-b@example.invalid',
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
      const target = requests.find(
        (r) => r.id === requestId && r.customerId === customerId && r.status !== 'cancelled',
      );
      if (!target) {
        return null;
      }
      target.status = 'cancelled';
      target.updatedAt = new Date();
      return target;
    },
    createCustomerSession: async (input) => {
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
      const existing = sessions.get(sidHash);
      if (!existing || existing.customerId !== customerId || existing.revokedAt !== null) {
        return false;
      }
      existing.revokedAt = new Date();
      return true;
    },
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-test-mode-'));
  fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');

  const app = await createApp({
    isProduction: options.env.NODE_ENV === 'production',
    rootDir: tmpDir,
    portalRouter,
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requests,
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

async function loginAs(baseUrl: string, bearerToken: string, origin: string) {
  const res = await fetch(`${baseUrl}/api/auth/session`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${bearerToken}`,
      Origin: origin,
    },
  });
  assert.equal(res.status, 200);
  const cookie = extractCookiePair(res.headers.getSetCookie(), CUSTOMER_SESSION_COOKIE);
  const body = (await res.json()) as { csrfToken: string; customer: { id: number } };
  return { cookie, csrfToken: body.csrfToken, customerId: body.customer.id };
}

describe('Development-Only Test Mode Isolation & End-to-End Flow', () => {
  it('1. evaluateTestMode enables ONLY when all 4 Development conditions pass and rejects any missing or Production condition', async () => {
    const valid = await evaluateTestMode({
      env: makeDevTestEnv(),
      queryCurrentDatabase: async () => REQUIRED_DEV_DB_NAME,
    });
    assert.equal(valid.enabled, true);
    assert.equal(valid.reasonCode, 'ENABLED');
    assert.equal(valid.actualDbName, REQUIRED_DEV_DB_NAME);

    // Production NODE_ENV always rejected even if ENABLE_TEST_MODE=true and dev DB name configured
    const prodNodeEnv = await evaluateTestMode({
      env: makeDevTestEnv({ NODE_ENV: 'production', ENABLE_TEST_MODE: 'true' }),
      queryCurrentDatabase: async () => REQUIRED_DEV_DB_NAME,
    });
    assert.equal(prodNodeEnv.enabled, false);
    assert.equal(prodNodeEnv.reasonCode, 'INVALID_NODE_ENV');

    // Missing/other NODE_ENV rejected
    for (const badNodeEnv of [undefined, '', 'test', 'staging']) {
      const res = await evaluateTestMode({
        env: makeDevTestEnv({ NODE_ENV: badNodeEnv }),
        queryCurrentDatabase: async () => REQUIRED_DEV_DB_NAME,
      });
      assert.equal(res.enabled, false);
      assert.equal(res.reasonCode, 'INVALID_NODE_ENV');
    }

    // Production SQL_DB_NAME rejected even in development with ENABLE_TEST_MODE=true
    const prodConfiguredDb = await evaluateTestMode({
      env: makeDevTestEnv({ SQL_DB_NAME: PROD_DB_NAME }),
      queryCurrentDatabase: async () => REQUIRED_DEV_DB_NAME,
    });
    assert.equal(prodConfiguredDb.enabled, false);
    assert.equal(prodConfiguredDb.reasonCode, 'INVALID_SQL_DB_NAME');

    // Missing ENABLE_TEST_MODE or 'false' rejected
    for (const badFlag of [undefined, '', 'false', '1']) {
      const res = await evaluateTestMode({
        env: makeDevTestEnv({ ENABLE_TEST_MODE: badFlag }),
        queryCurrentDatabase: async () => REQUIRED_DEV_DB_NAME,
      });
      assert.equal(res.enabled, false);
      assert.equal(res.reasonCode, 'TEST_MODE_FLAG_DISABLED');
    }

    // Actual DB connection pointing to Production rejected even when all env vars say dev
    const actualProdDb = await evaluateTestMode({
      env: makeDevTestEnv(),
      queryCurrentDatabase: async () => PROD_DB_NAME,
    });
    assert.equal(actualProdDb.enabled, false);
    assert.equal(actualProdDb.reasonCode, 'ACTUAL_DB_MISMATCH');

    // DB query failure fails closed
    const dbError = await evaluateTestMode({
      env: makeDevTestEnv(),
      queryCurrentDatabase: async () => {
        throw new Error('connection refused');
      },
    });
    assert.equal(dbError.enabled, false);
    assert.equal(dbError.reasonCode, 'DB_CHECK_FAILED');
  });

  it('2. Production server never exposes or accepts Test Mode requests even if ENABLE_TEST_MODE=true', async () => {
    const srv = await startTestModeHttpServer({
      env: makeProdTestEnv({ ENABLE_TEST_MODE: 'true' }),
      actualDbName: PROD_DB_NAME,
    });

    try {
      const statusRes = await fetch(`${srv.baseUrl}/api/test-mode/status`);
      assert.equal(statusRes.status, 404);
      assert.equal(((await statusRes.json()) as { code: string }).code, 'API_NOT_FOUND');

      const authA = await loginAs(srv.baseUrl, 'token-test-a', PROD_ORIGIN);

      const testCreateRes = await fetch(`${srv.baseUrl}/api/test-mode/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: PROD_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(testCreateRes.status, 403);
      assert.equal(((await testCreateRes.json()) as { code: string }).code, 'TEST_MODE_DISABLED');

      const flaggedCreateRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: PROD_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(flaggedCreateRes.status, 403);
      assert.equal(((await flaggedCreateRes.json()) as { code: string }).code, 'TEST_MODE_DISABLED');

      const cancelRes = await fetch(`${srv.baseUrl}/api/test-mode/requests/1/cancel`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: PROD_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
        },
      });
      assert.equal(cancelRes.status, 403);
      assert.equal(((await cancelRes.json()) as { code: string }).code, 'TEST_MODE_DISABLED');

      assert.equal(srv.requests.length, 0);
    } finally {
      await srv.close();
    }
  });

  it('3. Development server disables Test Mode and rejects test-mode writes when ENABLE_TEST_MODE is missing or current_database() is Production', async () => {
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';

    // Case A: ENABLE_TEST_MODE=false in development
    const srvDisabledFlag = await startTestModeHttpServer({
      env: makeDevTestEnv({ ENABLE_TEST_MODE: 'false' }),
      actualDbName: REQUIRED_DEV_DB_NAME,
    });
    try {
      const statusRes = await fetch(`${srvDisabledFlag.baseUrl}/api/test-mode/status`);
      assert.equal(statusRes.status, 200);
      assert.equal(((await statusRes.json()) as { enabled: boolean }).enabled, false);

      const authA = await loginAs(srvDisabledFlag.baseUrl, 'token-test-a', DEV_ORIGIN);
      const writeRes = await fetch(`${srvDisabledFlag.baseUrl}/api/test-mode/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(writeRes.status, 403);
      assert.equal(((await writeRes.json()) as { code: string }).code, 'TEST_MODE_DISABLED');
    } finally {
      await srvDisabledFlag.close();
    }

    // Case B: Actual DB returns cloud_sql_production_database despite dev env vars
    const srvActualProd = await startTestModeHttpServer({
      env: makeDevTestEnv({ ENABLE_TEST_MODE: 'true' }),
      actualDbName: PROD_DB_NAME,
    });
    try {
      const statusRes = await fetch(`${srvActualProd.baseUrl}/api/test-mode/status`);
      assert.equal(statusRes.status, 200);
      assert.equal(((await statusRes.json()) as { enabled: boolean }).enabled, false);

      const authA = await loginAs(srvActualProd.baseUrl, 'token-test-a', DEV_ORIGIN);
      const flaggedWrite = await fetch(`${srvActualProd.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(flaggedWrite.status, 403);
      assert.equal(((await flaggedWrite.json()) as { code: string }).code, 'TEST_MODE_DISABLED');
      assert.equal(srvActualProd.requests.length, 0);
    } finally {
      await srvActualProd.close();
      if (prevHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevHmr;
      }
    }
  });

  it('4. Full Development Test Mode API flow: status, submit, retrieve, 409 duplicate check, cancel -> resubmit, and cross-customer isolation', async () => {
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';
    const srv = await startTestModeHttpServer({
      env: makeDevTestEnv(),
      actualDbName: REQUIRED_DEV_DB_NAME,
    });

    try {
      const statusRes = await fetch(`${srv.baseUrl}/api/test-mode/status`);
      assert.equal(statusRes.status, 200);
      const statusJson = (await statusRes.json()) as {
        enabled: boolean;
        databaseName: string;
        bannerText: string;
      };
      assert.equal(statusJson.enabled, true);
      assert.equal(statusJson.databaseName, REQUIRED_DEV_DB_NAME);
      assert.equal(statusJson.bannerText, TEST_MODE_BANNER_TEXT);

      const authA = await loginAs(srv.baseUrl, 'token-test-a', DEV_ORIGIN);
      const authB = await loginAs(srv.baseUrl, 'token-test-b', DEV_ORIGIN);

      // Submit fictional test request through real /api/customer/requests endpoint
      const submitRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(submitRes.status, 201);
      const created = (await submitRes.json()) as {
        activeRequest: { id: number; status: string; phone: string; businessName: string };
      };
      assert.equal(created.activeRequest.status, 'submitted');
      assert.equal(created.activeRequest.phone, '+966500000123');

      // Retrieve saved request by ID and /active
      const getByIdRes = await fetch(
        `${srv.baseUrl}/api/customer/requests/${created.activeRequest.id}`,
        { headers: { Cookie: authA.cookie } },
      );
      assert.equal(getByIdRes.status, 200);
      const byIdBody = (await getByIdRes.json()) as { request: { id: number } };
      assert.equal(byIdBody.request.id, created.activeRequest.id);

      // Customer B cannot access or cancel Customer A's request
      const foreignGet = await fetch(
        `${srv.baseUrl}/api/customer/requests/${created.activeRequest.id}`,
        { headers: { Cookie: authB.cookie } },
      );
      assert.equal(foreignGet.status, 404);

      const foreignCancel = await fetch(
        `${srv.baseUrl}/api/test-mode/requests/${created.activeRequest.id}/cancel`,
        {
          method: 'POST',
          headers: {
            Cookie: authB.cookie,
            Origin: DEV_ORIGIN,
            [CSRF_HEADER_NAME]: authB.csrfToken,
          },
        },
      );
      assert.equal(foreignCancel.status, 404);

      // Second active submission is rejected with HTTP 409
      const dupRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          ...FICTIONAL_TEST_BUSINESS_PRESET,
          businessName: 'طلب مكرر للاختبار',
        }),
      });
      assert.equal(dupRes.status, 409);
      assert.equal(((await dupRes.json()) as { code: string }).code, 'DUPLICATE_ACTIVE_REQUEST');

      // Cancel Customer A's test request via Development Test Mode endpoint
      const cancelRes = await fetch(
        `${srv.baseUrl}/api/test-mode/requests/${created.activeRequest.id}/cancel`,
        {
          method: 'POST',
          headers: {
            Cookie: authA.cookie,
            Origin: DEV_ORIGIN,
            [CSRF_HEADER_NAME]: authA.csrfToken,
          },
        },
      );
      assert.equal(cancelRes.status, 200);
      const cancelJson = (await cancelRes.json()) as {
        cancelledRequest: { id: number; status: string };
      };
      assert.equal(cancelJson.cancelledRequest.status, 'cancelled');

      // Cancelled request does not block submitting a new request
      const resubmitRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          ...FICTIONAL_TEST_BUSINESS_PRESET,
          businessName: 'نشاط تجريبي جديد بعد الإلغاء',
        }),
      });
      assert.equal(resubmitRes.status, 201);
      const resubmitted = (await resubmitRes.json()) as {
        activeRequest: { id: number; businessName: string };
      };
      assert.notEqual(resubmitted.activeRequest.id, created.activeRequest.id);
      assert.equal(resubmitted.activeRequest.businessName, 'نشاط تجريبي جديد بعد الإلغاء');
    } finally {
      await srv.close();
      if (prevHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevHmr;
      }
    }
  });

  it('5. Real Development PostgreSQL integration: persists, blocks 23505 duplicates, allows post-cancel creation, and isolates customers without modifying existing rows', async (t) => {
    if (
      !process.env.SQL_HOST ||
      process.env.SQL_DB_NAME !== REQUIRED_DEV_DB_NAME ||
      !process.env.SQL_USER ||
      !process.env.SQL_PASSWORD
    ) {
      t.skip('Development Cloud SQL connection env vars are not configured in this environment.');
      return;
    }

    // Confirm real connection points strictly to cloud_sql_development_database before touching any test row
    const realEval = await evaluateTestMode({
      env: {
        ...process.env,
        NODE_ENV: 'development',
        ENABLE_TEST_MODE: 'true',
      },
    });
    assert.equal(realEval.enabled, true);
    assert.equal(realEval.actualDbName, REQUIRED_DEV_DB_NAME);

    const suffix = crypto.randomUUID();
    const uidA = `test-mode-a-${suffix}`;
    const uidB = `test-mode-b-${suffix}`;
    const createdCustomerIds: number[] = [];

    try {
      const custA = await upsertCustomerFromAuth({
        firebaseUid: uidA,
        email: `test-a-${suffix}@example.invalid`,
        displayName: 'اختبار آلي أ',
        photoUrl: null,
      });
      const custB = await upsertCustomerFromAuth({
        firebaseUid: uidB,
        email: `test-b-${suffix}@example.invalid`,
        displayName: 'اختبار آلي ب',
        photoUrl: null,
      });
      createdCustomerIds.push(custA.customer.id, custB.customer.id);

      // 1. Persist first fictional request in real Development PostgreSQL
      const firstRow = await createCustomerProfileRequest({
        customerId: custA.customer.id,
        businessName: 'مقهى الاختبار التلقائي',
        businessCategory: 'مقهى',
        businessType: 'storefront',
        city: 'الرياض',
        district: 'الياسمين',
        addressOrServiceArea: 'شارع الاختبار 1',
        phone: '+966500000123',
        workingHours: '8 ص - 10 م',
        websiteUrl: 'https://test-business.invalid/',
      });
      assert.equal(firstRow.status, 'submitted');

      // 2. Retrieve via repository
      const fetchedById = await getProfileRequestByIdForCustomer(firstRow.id, custA.customer.id);
      assert.equal(fetchedById?.id, firstRow.id);
      const activeForA = await getActiveRequestForCustomer(custA.customer.id);
      assert.equal(activeForA?.id, firstRow.id);

      // 3. Cross-customer isolation
      const forbiddenLookup = await getProfileRequestByIdForCustomer(firstRow.id, custB.customer.id);
      assert.equal(forbiddenLookup, null);
      const activeForB = await getActiveRequestForCustomer(custB.customer.id);
      assert.equal(activeForB, null);
      const forbiddenCancel = await cancelCustomerProfileRequest(firstRow.id, custB.customer.id);
      assert.equal(forbiddenCancel, null);

      // 4. Duplicate active request rejected by repo & partial unique index
      await assert.rejects(
        () =>
          createCustomerProfileRequest({
            customerId: custA.customer.id,
            businessName: 'طلب مكرر',
            businessCategory: 'مقهى',
            businessType: 'storefront',
            city: 'الرياض',
            district: 'الياسمين',
            addressOrServiceArea: 'شارع الاختبار 2',
            phone: '+966500000124',
            workingHours: '8 ص - 10 م',
            websiteUrl: null,
          }),
        (err: unknown) => err instanceof DuplicateActiveRequestError,
      );

      // Verify raw PostgreSQL partial unique index 23505 enforcement directly
      await assert.rejects(
        () =>
          pool.query(
            `INSERT INTO public.profile_requests (customer_id, status, business_name) VALUES ($1, 'submitted', 'raw-dup')`,
            [custA.customer.id],
          ),
        (err: unknown) =>
          typeof err === 'object' &&
          err !== null &&
          'code' in err &&
          (err as { code?: unknown }).code === '23505',
      );

      // 5. Cancel test request, then verify a new request succeeds
      const cancelled = await cancelCustomerProfileRequest(firstRow.id, custA.customer.id);
      assert.equal(cancelled?.status, 'cancelled');

      const secondRow = await createCustomerProfileRequest({
        customerId: custA.customer.id,
        businessName: 'مقهى الاختبار بعد الإلغاء',
        businessCategory: 'مقهى',
        businessType: 'hybrid',
        city: 'جدة',
        district: 'الشاطئ',
        addressOrServiceArea: 'كورنيش جدة التجريبي',
        phone: '+966500000125',
        workingHours: '9 ص - 11 م',
        websiteUrl: null,
      });
      assert.notEqual(secondRow.id, firstRow.id);
      assert.equal(secondRow.status, 'submitted');
    } finally {
      // Clean up ONLY the synthetic test customers created by this test run (never existing rows)
      if (createdCustomerIds.length > 0) {
        await db.delete(customers).where(inArray(customers.id, createdCustomerIds));
      } else {
        await db.delete(customers).where(eq(customers.firebaseUid, uidA));
        await db.delete(customers).where(eq(customers.firebaseUid, uidB));
      }
    }
  });

  it('6. Regression: active request matches owning customer across session restore/reload, isolates other customers, and disables HTTP caching', async () => {
    const prevHmr = process.env.DISABLE_HMR;
    process.env.DISABLE_HMR = 'true';
    const srv = await startTestModeHttpServer({
      env: makeDevTestEnv(),
      actualDbName: REQUIRED_DEV_DB_NAME,
    });

    try {
      const authA = await loginAs(srv.baseUrl, 'token-test-a', DEV_ORIGIN);
      const authB = await loginAs(srv.baseUrl, 'token-test-b', DEV_ORIGIN);
      assert.notEqual(authA.customerId, authB.customerId);

      const submitRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: DEV_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          [TEST_MODE_HEADER_NAME]: 'true',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(FICTIONAL_TEST_BUSINESS_PRESET),
      });
      assert.equal(submitRes.status, 201);
      const created = (await submitRes.json()) as { activeRequest: { id: number; status: string } };

      // Simulate reopening preview as owning Customer A: /auth/me, /requests/active, and /requests/:id all return the request with no-store
      const meA = await fetch(`${srv.baseUrl}/api/auth/me`, { headers: { Cookie: authA.cookie } });
      assert.equal(meA.status, 200);
      assert.equal(meA.headers.get('cache-control'), 'no-store');
      const meABody = (await meA.json()) as {
        customer: { id: number };
        activeRequest: { id: number; status: string } | null;
      };
      assert.equal(meABody.customer.id, authA.customerId);
      assert.equal(meABody.activeRequest?.id, created.activeRequest.id);
      assert.equal(meABody.activeRequest?.status, 'submitted');

      const activeA = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(activeA.status, 200);
      assert.equal(activeA.headers.get('cache-control'), 'no-store');
      const activeABody = (await activeA.json()) as { activeRequest: { id: number } | null };
      assert.equal(activeABody.activeRequest?.id, created.activeRequest.id);

      const byIdA = await fetch(`${srv.baseUrl}/api/customer/requests/${created.activeRequest.id}`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(byIdA.status, 200);
      assert.equal(byIdA.headers.get('cache-control'), 'no-store');

      // Reopening preview under Customer B returns activeRequest: null and 404 on Customer A's request ID
      const meB = await fetch(`${srv.baseUrl}/api/auth/me`, { headers: { Cookie: authB.cookie } });
      assert.equal(meB.status, 200);
      assert.equal(meB.headers.get('cache-control'), 'no-store');
      const meBBody = (await meB.json()) as {
        customer: { id: number };
        activeRequest: { id: number } | null;
      };
      assert.equal(meBBody.customer.id, authB.customerId);
      assert.equal(meBBody.activeRequest, null);

      const activeB = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: authB.cookie },
      });
      assert.equal(activeB.status, 200);
      assert.equal(activeB.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await activeB.json(), { activeRequest: null });

      const byIdB = await fetch(`${srv.baseUrl}/api/customer/requests/${created.activeRequest.id}`, {
        headers: { Cookie: authB.cookie },
      });
      assert.equal(byIdB.status, 404);
      assert.equal(((await byIdB.json()) as { code: string }).code, 'REQUEST_NOT_FOUND');
    } finally {
      await srv.close();
      if (prevHmr === undefined) {
        delete process.env.DISABLE_HMR;
      } else {
        process.env.DISABLE_HMR = prevHmr;
      }
    }
  });

  it('7, 8 & 9. Real Development PostgreSQL customer_sessions maintenance: scoped cleanup, 9-active overlap, and 12-login concurrent burst', async (t) => {
    if (
      !process.env.SQL_HOST ||
      process.env.SQL_DB_NAME !== REQUIRED_DEV_DB_NAME ||
      !process.env.SQL_USER ||
      !process.env.SQL_PASSWORD
    ) {
      t.skip('Development Cloud SQL connection env vars are not configured in this environment.');
      return;
    }

    const realEval = await evaluateTestMode({
      env: {
        ...process.env,
        NODE_ENV: 'development',
        ENABLE_TEST_MODE: 'true',
      },
    });
    assert.equal(realEval.enabled, true);
    assert.equal(realEval.actualDbName, REQUIRED_DEV_DB_NAME);

    const suffix = crypto.randomUUID();
    const uidCleanup = `test-sess-cleanup-${suffix}`;
    const uidOverlap = `test-sess-overlap-${suffix}`;
    const uidBurst = `test-sess-burst-${suffix}`;
    const createdCustomerIds: number[] = [];

    try {
      const custCleanup = await upsertCustomerFromAuth({
        firebaseUid: uidCleanup,
        email: `sess-cleanup-${suffix}@example.invalid`,
        displayName: 'اختبار جلسات 1',
        photoUrl: null,
      });
      const custOverlap = await upsertCustomerFromAuth({
        firebaseUid: uidOverlap,
        email: `sess-overlap-${suffix}@example.invalid`,
        displayName: 'اختبار جلسات 2',
        photoUrl: null,
      });
      const custBurst = await upsertCustomerFromAuth({
        firebaseUid: uidBurst,
        email: `sess-burst-${suffix}@example.invalid`,
        displayName: 'اختبار جلسات 3',
        photoUrl: null,
      });
      createdCustomerIds.push(
        custCleanup.customer.id,
        custOverlap.customer.id,
        custBurst.customer.id,
      );

      // Test 7: Scoped cleanup distinguishes expired, >30d revoked, <30d revoked, and active sessions
      const now = new Date('2026-11-27T12:00:00.000Z');
      const future = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
      const expiredAt = new Date(now.getTime() - 60 * 1000);
      const oldRevokedAt = new Date(now.getTime() - 31 * 24 * 60 * 60 * 1000);
      const recentRevokedAt = new Date(now.getTime() - 5 * 24 * 60 * 60 * 1000);

      const preservedHash = `preserve-${suffix}`;
      await db.insert(customerSessions).values([
        // 2 expired rows (1 unrevoked, 1 recently revoked) -> both deleted
        {
          customerId: custCleanup.customer.id,
          sidHash: `exp-1-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: expiredAt,
          revokedAt: null,
        },
        {
          customerId: custCleanup.customer.id,
          sidHash: `exp-2-${suffix}`,
          createdAt: recentRevokedAt,
          expiresAt: expiredAt,
          revokedAt: recentRevokedAt,
        },
        // 2 old revoked (>30d) rows -> both deleted
        {
          customerId: custCleanup.customer.id,
          sidHash: `old-rev-1-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: future,
          revokedAt: oldRevokedAt,
        },
        {
          customerId: custCleanup.customer.id,
          sidHash: `old-rev-2-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: future,
          revokedAt: oldRevokedAt,
        },
        // 2 recent revoked (<30d, non-expired) rows -> retained for audit
        {
          customerId: custCleanup.customer.id,
          sidHash: `recent-rev-1-${suffix}`,
          createdAt: recentRevokedAt,
          expiresAt: future,
          revokedAt: recentRevokedAt,
        },
        {
          customerId: custCleanup.customer.id,
          sidHash: `recent-rev-2-${suffix}`,
          createdAt: recentRevokedAt,
          expiresAt: future,
          revokedAt: recentRevokedAt,
        },
        // 5 active + 1 preserved active = 6 active total (<= 10) -> all preserved
        ...Array.from({ length: 5 }, (_, idx) => ({
          customerId: custCleanup.customer.id,
          sidHash: `active-${idx}-${suffix}`,
          createdAt: new Date(now.getTime() - (10 - idx) * 1000),
          expiresAt: future,
          revokedAt: null,
        })),
        {
          customerId: custCleanup.customer.id,
          sidHash: preservedHash,
          createdAt: now,
          expiresAt: future,
          revokedAt: null,
        },
      ]);

      const cleanupRes = await maintainCustomerSessions({
        customerId: custCleanup.customer.id,
        preserveSidHash: preservedHash,
        now,
      });
      assert.equal(cleanupRes.deletedExpiredCount, 2);
      assert.equal(cleanupRes.deletedOldRevokedCount, 2);
      assert.equal(cleanupRes.revokedExcessActiveCount, 0);
      assert.equal(cleanupRes.remainingActiveCount, 6);

      const remainingCleanupRows = await db
        .select()
        .from(customerSessions)
        .where(eq(customerSessions.customerId, custCleanup.customer.id));
      assert.equal(remainingCleanupRows.length, 8);
      assert.equal(
        remainingCleanupRows.filter((r) => r.revokedAt !== null).length,
        2,
      );
      assert.equal(
        remainingCleanupRows.find((r) => r.sidHash === preservedHash)?.revokedAt,
        null,
      );

      // Test 8: Starting from 9 active sessions, 2 overlapping logins converge cleanly to 10 active
      const realNow = new Date();
      const realFuture = new Date(realNow.getTime() + 7 * 24 * 60 * 60 * 1000);
      for (let i = 0; i < 9; i++) {
        await createCustomerSessionRecord({
          customerId: custOverlap.customer.id,
          sidHash: `overlap-init-${i}-${suffix}`,
          createdAt: new Date(realNow.getTime() - (20 - i) * 1000),
          expiresAt: realFuture,
        });
      }

      const overlapNewHashes = [`overlap-new-1-${suffix}`, `overlap-new-2-${suffix}`];
      await Promise.all(
        overlapNewHashes.map(async (sidHash, idx) => {
          await createCustomerSessionRecord({
            customerId: custOverlap.customer.id,
            sidHash,
            createdAt: new Date(realNow.getTime() + (idx + 1) * 10),
            expiresAt: realFuture,
          });
          return maintainCustomerSessions({
            customerId: custOverlap.customer.id,
            preserveSidHash: sidHash,
          });
        }),
      );

      const overlapRows = await db
        .select()
        .from(customerSessions)
        .where(eq(customerSessions.customerId, custOverlap.customer.id));
      const overlapActive = overlapRows.filter((r) => r.revokedAt === null);
      assert.equal(overlapActive.length, MAX_ACTIVE_SESSIONS_PER_CUSTOMER);
      assert.equal(
        overlapActive.some((r) => r.sidHash === overlapNewHashes[1]),
        true,
      );
      assert.equal(
        overlapRows.find((r) => r.sidHash === `overlap-init-0-${suffix}`)?.revokedAt !== null,
        true,
      );

      // Test 9: 12-login concurrent burst converges deterministically to 10 active (never 9, never >10)
      const burstHashes = Array.from({ length: 12 }, (_, idx) => `burst-${idx}-${suffix}`);
      await Promise.all(
        burstHashes.map(async (sidHash, idx) => {
          await createCustomerSessionRecord({
            customerId: custBurst.customer.id,
            sidHash,
            createdAt: new Date(realNow.getTime() + (idx + 1) * 20),
            expiresAt: realFuture,
          });
          return maintainCustomerSessions({
            customerId: custBurst.customer.id,
            preserveSidHash: sidHash,
          });
        }),
      );

      const burstRows = await db
        .select()
        .from(customerSessions)
        .where(eq(customerSessions.customerId, custBurst.customer.id));
      const burstActive = burstRows.filter((r) => r.revokedAt === null);
      assert.equal(burstRows.length, 12);
      assert.equal(burstActive.length, MAX_ACTIVE_SESSIONS_PER_CUSTOMER);
      assert.equal(
        burstActive.some((r) => r.sidHash === burstHashes[11]),
        true,
      );
    } finally {
      if (createdCustomerIds.length > 0) {
        await db.delete(customers).where(inArray(customers.id, createdCustomerIds));
      } else {
        await db
          .delete(customers)
          .where(inArray(customers.firebaseUid, [uidCleanup, uidOverlap, uidBurst]));
      }
    }
  });

  it('10. Real Development PostgreSQL customer_sessions maintenance: handles inactive preserveSidHash at exact cap 10 and isolates customers', async (t) => {
    if (
      !process.env.SQL_HOST ||
      process.env.SQL_DB_NAME !== REQUIRED_DEV_DB_NAME ||
      !process.env.SQL_USER ||
      !process.env.SQL_PASSWORD
    ) {
      t.skip('Development Cloud SQL connection env vars are not configured in this environment.');
      return;
    }

    const suffix = crypto.randomUUID();
    const uidTarget = `test-sess-iso-a-${suffix}`;
    const uidOther = `test-sess-iso-b-${suffix}`;
    const createdCustomerIds: number[] = [];

    try {
      const custTarget = await upsertCustomerFromAuth({
        firebaseUid: uidTarget,
        email: `sess-iso-a-${suffix}@example.invalid`,
        displayName: 'عزل جلسات 1',
        photoUrl: null,
      });
      const custOther = await upsertCustomerFromAuth({
        firebaseUid: uidOther,
        email: `sess-iso-b-${suffix}@example.invalid`,
        displayName: 'عزل جلسات 2',
        photoUrl: null,
      });
      createdCustomerIds.push(custTarget.customer.id, custOther.customer.id);

      const now = new Date('2026-11-27T12:00:00.000Z');
      const future = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
      const expiredAt = new Date(now.getTime() - 60 * 1000);
      const oldRevokedAt = new Date(now.getTime() - 35 * 24 * 60 * 60 * 1000);
      const recentRevokedAt = new Date(now.getTime() - 2 * 24 * 60 * 60 * 1000);
      const inactivePreserveHash = `target-revoked-preserve-${suffix}`;

      // Customer 1: 12 active sessions + 1 expired + 1 >30d revoked + 1 recent revoked passed as preserveSidHash
      await db.insert(customerSessions).values([
        ...Array.from({ length: 12 }, (_, idx) => ({
          customerId: custTarget.customer.id,
          sidHash: `target-active-${idx}-${suffix}`,
          createdAt: new Date(now.getTime() - (20 - idx) * 1000),
          expiresAt: future,
          revokedAt: null,
        })),
        {
          customerId: custTarget.customer.id,
          sidHash: `target-expired-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: expiredAt,
          revokedAt: null,
        },
        {
          customerId: custTarget.customer.id,
          sidHash: `target-old-revoked-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: future,
          revokedAt: oldRevokedAt,
        },
        {
          customerId: custTarget.customer.id,
          sidHash: inactivePreserveHash,
          createdAt: now,
          expiresAt: future,
          revokedAt: recentRevokedAt,
        },
      ]);

      // Customer 2: 8 active + 1 expired + 1 >30d revoked + 1 recent revoked -> must remain untouched
      await db.insert(customerSessions).values([
        ...Array.from({ length: 8 }, (_, idx) => ({
          customerId: custOther.customer.id,
          sidHash: `other-active-${idx}-${suffix}`,
          createdAt: new Date(now.getTime() - (10 - idx) * 1000),
          expiresAt: future,
          revokedAt: null,
        })),
        {
          customerId: custOther.customer.id,
          sidHash: `other-expired-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: expiredAt,
          revokedAt: null,
        },
        {
          customerId: custOther.customer.id,
          sidHash: `other-old-revoked-${suffix}`,
          createdAt: oldRevokedAt,
          expiresAt: future,
          revokedAt: oldRevokedAt,
        },
        {
          customerId: custOther.customer.id,
          sidHash: `other-recent-revoked-${suffix}`,
          createdAt: recentRevokedAt,
          expiresAt: future,
          revokedAt: recentRevokedAt,
        },
      ]);

      // Inactive preserveSidHash must keep exactly 10 active sessions (not shrink to 9)
      const res = await maintainCustomerSessions({
        customerId: custTarget.customer.id,
        preserveSidHash: inactivePreserveHash,
        now,
      });
      assert.equal(res.deletedExpiredCount, 1);
      assert.equal(res.deletedOldRevokedCount, 1);
      assert.equal(res.revokedExcessActiveCount, 2);
      assert.equal(res.remainingActiveCount, MAX_ACTIVE_SESSIONS_PER_CUSTOMER);

      const targetRows = await db
        .select()
        .from(customerSessions)
        .where(eq(customerSessions.customerId, custTarget.customer.id));
      assert.equal(targetRows.filter((r) => r.revokedAt === null).length, 10);
      assert.equal(
        targetRows.find((r) => r.sidHash === `target-active-0-${suffix}`)?.revokedAt !== null,
        true,
      );
      assert.equal(
        targetRows.find((r) => r.sidHash === `target-active-11-${suffix}`)?.revokedAt,
        null,
      );

      // Customer 2's rows (all 11, including expired and >30d revoked) remain completely untouched
      const otherRows = await db
        .select()
        .from(customerSessions)
        .where(eq(customerSessions.customerId, custOther.customer.id));
      assert.equal(otherRows.length, 11);
      assert.equal(otherRows.filter((r) => r.revokedAt === null).length, 9); // 8 active + 1 unrevoked expired
      assert.ok(otherRows.some((r) => r.sidHash === `other-expired-${suffix}`));
      assert.ok(otherRows.some((r) => r.sidHash === `other-old-revoked-${suffix}`));
    } finally {
      if (createdCustomerIds.length > 0) {
        await db.delete(customers).where(inArray(customers.id, createdCustomerIds));
      } else {
        await db
          .delete(customers)
          .where(inArray(customers.firebaseUid, [uidTarget, uidOther]));
      }
    }
  });
});



