import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { createApp } from '../server.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
} from '../src/auth/session.ts';
import { DuplicateActiveRequestError } from '../src/db/repositories/profileRequestRepo.ts';
import type { CustomerRow, CustomerSessionRow, ProfileRequestRow } from '../src/db/schema.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';
import {
  CreateProfileRequestInputSchema,
  normalizeOptionalWebsiteUrl,
  normalizeSaudiPhone,
} from '../src/shared/contracts.ts';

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
  const now = new Date('2026-11-26T00:00:00.000Z');
  return {
    'uid-a': {
      id: 101,
      firebaseUid: 'uid-a',
      email: 'a@saudi-biz.sa',
      displayName: 'فهد الشمري',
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
      displayName: 'نورة القحطاني',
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

function makeValidPayload(overrides: Record<string, unknown> = {}) {
  return {
    businessName: 'مطعم ومشويات النخيل',
    businessCategory: 'مطعم',
    businessType: 'storefront',
    city: 'الرياض',
    district: 'العليا',
    addressOrServiceArea: 'طريق الملك فهد، مبنى 42، بجوار برج الفيصلية',
    phone: '050 123 4567',
    workingHours: 'السبت - الخميس 9:00 ص - 11:00 م',
    websiteUrl: 'nakheel.sa',
    ...overrides,
  };
}

interface RequestTestServerOptions {
  failCreateRequest?: boolean;
  failFetchRequest?: boolean;
  initialRequests?: ProfileRequestRow[];
}

async function startRequestTestServer(options: RequestTestServerOptions = {}) {
  const prodEnv = makeProdEnv();
  const customersByUid = makeCustomers();
  const sessions = new Map<string, CustomerSessionRow>();
  const requests: ProfileRequestRow[] = [...(options.initialRequests ?? [])];
  let nextSessionId = 1;
  let nextRequestId = requests.reduce((max, r) => Math.max(max, r.id), 0) + 1;

  const portalRouter = createPortalRouter({
    getEnv: () => prodEnv,
    verifyBearerToken: async (authHeader): Promise<DecodedIdToken | null> => {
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
    getActiveRequestForCustomer: async (customerId) => {
      if (options.failFetchRequest) {
        throw new Error('DB read timeout');
      }
      const matches = requests
        .filter((r) => r.customerId === customerId && r.status !== 'cancelled')
        .sort((a, b) => b.updatedAt.getTime() - a.updatedAt.getTime());
      return matches[0] ?? null;
    },
    createCustomerProfileRequest: async (input) => {
      if (options.failCreateRequest) {
        throw new Error('ECONNREFUSED 10.0.0.5:5432 password=secret');
      }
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
    getProfileRequestByIdForCustomer: async (requestId, customerId) => {
      if (options.failFetchRequest) {
        throw new Error('DB connection reset during lookup');
      }
      return requests.find((r) => r.id === requestId && r.customerId === customerId) ?? null;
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-requests-test-'));
  fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'dist', 'index.html'), '<!doctype html><html></html>', 'utf8');

  const app = await createApp({
    isProduction: true,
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
  return { cookie, csrfToken: body.csrfToken, customerId: body.customer.id };
}

describe('Customer Business Profile Request Flow & Security', () => {
  it('1. Normalizes Saudi mobile/landline numbers (including Arabic-Indic digits) and validates optional website URLs', () => {
    assert.equal(normalizeSaudiPhone('0501234567'), '+966501234567');
    assert.equal(normalizeSaudiPhone('+966 50 123 4567'), '+966501234567');
    assert.equal(normalizeSaudiPhone('00966551234567'), '+966551234567');
    assert.equal(normalizeSaudiPhone('966541234567'), '+966541234567');
    assert.equal(normalizeSaudiPhone('501234567'), '+966501234567');
    assert.equal(normalizeSaudiPhone('٠٥٠١٢٣٤٥٦٧'), '+966501234567');
    assert.equal(normalizeSaudiPhone('011-456-7890'), '+966114567890');
    assert.equal(normalizeSaudiPhone('+14155551234'), null);
    assert.equal(normalizeSaudiPhone('0401234567'), null);
    assert.equal(normalizeSaudiPhone('050123'), null);

    assert.deepEqual(normalizeOptionalWebsiteUrl(''), { ok: true, value: null });
    assert.deepEqual(normalizeOptionalWebsiteUrl(null), { ok: true, value: null });
    assert.deepEqual(normalizeOptionalWebsiteUrl('example.sa'), {
      ok: true,
      value: 'https://example.sa/',
    });
    assert.equal(normalizeOptionalWebsiteUrl('javascript:alert(1)').ok, false);
    assert.equal(normalizeOptionalWebsiteUrl('http://localhost:3000').ok, false);

    const parsed = CreateProfileRequestInputSchema.safeParse(makeValidPayload());
    assert.equal(parsed.success, true);
  });

  it('2. Successful request submission normalizes fields, ignores forged customerId/status, and updates /api/auth/me', async () => {
    const srv = await startRequestTestServer();
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');

      const submitRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(
          makeValidPayload({
            customerId: 99999,
            status: 'approved',
            phone: '٠٥٠ ١٢٣ ٤٥٦٧',
            websiteUrl: 'nakheel.sa',
          }),
        ),
      });

      assert.equal(submitRes.status, 201);
      const createdBody = (await submitRes.json()) as {
        activeRequest: {
          id: number;
          status: string;
          businessName: string;
          businessCategory: string;
          businessType: string;
          city: string;
          district: string;
          addressOrServiceArea: string;
          phone: string;
          workingHours: string;
          websiteUrl: string | null;
        };
      };

      assert.equal(createdBody.activeRequest.status, 'submitted');
      assert.equal(createdBody.activeRequest.businessName, 'مطعم ومشويات النخيل');
      assert.equal(createdBody.activeRequest.businessCategory, 'مطعم');
      assert.equal(createdBody.activeRequest.businessType, 'storefront');
      assert.equal(createdBody.activeRequest.city, 'الرياض');
      assert.equal(createdBody.activeRequest.district, 'العليا');
      assert.equal(createdBody.activeRequest.phone, '+966501234567');
      assert.equal(createdBody.activeRequest.websiteUrl, 'https://nakheel.sa/');

      assert.equal(srv.requests.length, 1);
      assert.equal(srv.requests[0].customerId, authA.customerId);
      assert.equal(srv.requests[0].status, 'submitted');

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(meRes.status, 200);
      const meBody = (await meRes.json()) as { activeRequest: { id: number; phone: string } | null };
      assert.equal(meBody.activeRequest?.id, createdBody.activeRequest.id);
      assert.equal(meBody.activeRequest?.phone, '+966501234567');
    } finally {
      await srv.close();
    }
  });

  it('3. Rejects missing and invalid fields with 400 VALIDATION_ERROR and structured fieldErrors without inserting', async () => {
    const srv = await startRequestTestServer();
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');

      const invalidRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          businessName: '',
          businessCategory: 'أ',
          businessType: 'invalid_type',
          city: '',
          district: '',
          addressOrServiceArea: '12',
          phone: '+14155551234',
          workingHours: '',
          websiteUrl: 'javascript:alert(1)',
        }),
      });

      assert.equal(invalidRes.status, 400);
      const errBody = (await invalidRes.json()) as {
        code: string;
        error: string;
        fieldErrors: Record<string, string>;
      };
      assert.equal(errBody.code, 'VALIDATION_ERROR');
      assert.ok(errBody.fieldErrors.businessName);
      assert.ok(errBody.fieldErrors.businessCategory);
      assert.ok(errBody.fieldErrors.businessType);
      assert.ok(errBody.fieldErrors.city);
      assert.ok(errBody.fieldErrors.district);
      assert.ok(errBody.fieldErrors.addressOrServiceArea);
      assert.ok(errBody.fieldErrors.phone);
      assert.ok(errBody.fieldErrors.workingHours);
      assert.ok(errBody.fieldErrors.websiteUrl);
      assert.equal(srv.requests.length, 0);
    } finally {
      await srv.close();
    }
  });

  it('4. Rejects unauthenticated, CSRF-missing, foreign-origin, and revoked-session requests', async () => {
    const srv = await startRequestTestServer();
    try {
      const unauthPost = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(unauthPost.status, 401);

      const unauthActive = await fetch(`${srv.baseUrl}/api/customer/requests/active`);
      assert.equal(unauthActive.status, 401);

      const unauthById = await fetch(`${srv.baseUrl}/api/customer/requests/1`);
      assert.equal(unauthById.status, 401);

      const authA = await loginAs(srv.baseUrl, 'token-a');

      const noCsrf = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(noCsrf.status, 403);
      assert.equal(((await noCsrf.json()) as { code: string }).code, 'CSRF_TOKEN_INVALID');

      const foreignOrigin = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: 'https://evil.example',
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(foreignOrigin.status, 403);
      assert.equal(((await foreignOrigin.json()) as { code: string }).code, 'ORIGIN_MISMATCH');

      // Logout revokes session on server; subsequent POST must fail with 401 SESSION_REVOKED
      const logoutRes = await fetch(`${srv.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
        },
      });
      assert.equal(logoutRes.status, 200);

      const postAfterLogout = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(postAfterLogout.status, 401);
      assert.equal(((await postAfterLogout.json()) as { code: string }).code, 'SESSION_REVOKED');
    } finally {
      await srv.close();
    }
  });

  it('5. Enforces strict customer isolation across /api/customer/requests/active and /api/customer/requests/:id', async () => {
    const srv = await startRequestTestServer();
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');
      const authB = await loginAs(srv.baseUrl, 'token-b');

      const createA = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload({ businessName: 'شركة ألف' })),
      });
      assert.equal(createA.status, 201);
      const bodyA = (await createA.json()) as { activeRequest: { id: number } };

      // Customer B sees no active request and cannot read Customer A's request ID
      const activeB = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: authB.cookie },
      });
      assert.equal(activeB.status, 200);
      assert.equal(((await activeB.json()) as { activeRequest: unknown }).activeRequest, null);

      const getAByB = await fetch(`${srv.baseUrl}/api/customer/requests/${bodyA.activeRequest.id}`, {
        headers: { Cookie: authB.cookie },
      });
      assert.equal(getAByB.status, 404);
      assert.equal(((await getAByB.json()) as { code: string }).code, 'REQUEST_NOT_FOUND');

      // Customer A can read their own request by ID
      const getAByA = await fetch(`${srv.baseUrl}/api/customer/requests/${bodyA.activeRequest.id}`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(getAByA.status, 200);

      // Customer B can still submit their own separate active request
      const createB = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authB.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authB.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(
          makeValidPayload({
            businessName: 'مؤسسة باء',
            businessType: 'service_area',
            websiteUrl: '',
          }),
        ),
      });
      assert.equal(createB.status, 201);
      const bodyB = (await createB.json()) as {
        activeRequest: { id: number; websiteUrl: string | null };
      };
      assert.equal(bodyB.activeRequest.websiteUrl, null);

      // Customer A cannot read Customer B's request ID
      const getBByA = await fetch(`${srv.baseUrl}/api/customer/requests/${bodyB.activeRequest.id}`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(getBByA.status, 404);
    } finally {
      await srv.close();
    }
  });

  it('6. Prevents duplicate active requests for the same customer (409) while allowing submission after cancelled request', async () => {
    const cancelledOld: ProfileRequestRow = {
      id: 10,
      customerId: 101,
      status: 'cancelled',
      businessName: 'طلب ملغى قديم',
      businessCategory: 'مطعم',
      businessType: 'storefront',
      city: 'الرياض',
      district: 'الملز',
      addressOrServiceArea: 'شارع الستين',
      phone: '+966501111111',
      workingHours: '9-5',
      websiteUrl: null,
      createdAt: new Date('2026-11-20T00:00:00.000Z'),
      updatedAt: new Date('2026-11-20T00:00:00.000Z'),
    };

    const srv = await startRequestTestServer({ initialRequests: [cancelledOld] });
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');

      // First active request succeeds even though a cancelled historical request exists
      const firstRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(firstRes.status, 201);

      // Second submission while active request exists is rejected with 409
      const dupRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload({ businessName: 'طلب مكرر' })),
      });
      assert.equal(dupRes.status, 409);
      assert.equal(((await dupRes.json()) as { code: string }).code, 'DUPLICATE_ACTIVE_REQUEST');
      assert.equal(
        srv.requests.filter((r) => r.customerId === 101 && r.status !== 'cancelled').length,
        1,
      );
    } finally {
      await srv.close();
    }
  });

  it('7. Fails safely on database errors (503) without leaking internals or falsely returning success', async () => {
    const srv = await startRequestTestServer();
    try {
      const authA = await loginAs(srv.baseUrl, 'token-a');

      srv.options.failCreateRequest = true;
      const createErrRes = await fetch(`${srv.baseUrl}/api/customer/requests`, {
        method: 'POST',
        headers: {
          Cookie: authA.cookie,
          Origin: TRUSTED_ORIGIN,
          [CSRF_HEADER_NAME]: authA.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(makeValidPayload()),
      });
      assert.equal(createErrRes.status, 503);
      const createErrBody = (await createErrRes.json()) as { code: string; error: string };
      assert.equal(createErrBody.code, 'REQUEST_CREATE_FAILED');
      assert.equal(createErrBody.error.includes('ECONNREFUSED'), false);
      assert.equal(createErrBody.error.includes('secret'), false);
      assert.equal(srv.requests.length, 0);

      srv.options.failFetchRequest = true;
      const activeErrRes = await fetch(`${srv.baseUrl}/api/customer/requests/active`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(activeErrRes.status, 503);
      assert.equal(((await activeErrRes.json()) as { code: string }).code, 'REQUEST_FETCH_FAILED');

      const idErrRes = await fetch(`${srv.baseUrl}/api/customer/requests/1`, {
        headers: { Cookie: authA.cookie },
      });
      assert.equal(idErrRes.status, 503);
      assert.equal(((await idErrRes.json()) as { code: string }).code, 'REQUEST_FETCH_FAILED');
    } finally {
      await srv.close();
    }
  });
});
