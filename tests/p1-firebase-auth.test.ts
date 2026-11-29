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
  createRequireCustomerAuth,
  FirebaseAuthVerificationError,
  hasVerifiedEmailClaim,
  verifyBearerFirebaseToken,
  type VerifyIdTokenFn,
} from '../src/auth/middleware.ts';
import type {
  CustomerRow,
  CustomerSessionRow,
  InternalOperatorRow,
} from '../src/db/schema.ts';
import { createRequireInternalOperator } from '../src/ops/middleware.ts';
import { createPortalRouter } from '../src/portal/api/router.ts';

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
    INTERNAL_OPERATOR_EMAILS: 'ops@raas.sa',
  };
}

function makeCustomerRow(): CustomerRow {
  const now = new Date('2026-11-24T00:00:00.000Z');
  return {
    id: 7,
    firebaseUid: 'cust-uid-7',
    email: 'customer@saudi-biz.sa',
    displayName: 'سارة الدوسري',
    photoUrl: null,
    locale: 'ar-SA',
    createdAt: now,
    updatedAt: now,
    lastLoginAt: now,
  };
}

function makeFirebaseError(code: string, message: string) {
  const err = new Error(message) as Error & { code: string };
  err.code = code;
  return err;
}

async function startAuthTestServer(verifyIdTokenMock: VerifyIdTokenFn) {
  const prodEnv = makeProdEnv();
  const customer = makeCustomerRow();
  const sessionStore = new Map<string, CustomerSessionRow>();
  let nextSessionId = 1;

  const sharedVerifyBearer = (authHeader: string | undefined) =>
    verifyBearerFirebaseToken(authHeader, verifyIdTokenMock, prodEnv);

  const portalRouter = createPortalRouter({
    getEnv: () => prodEnv,
    verifyBearerToken: sharedVerifyBearer,
    getCustomerByUid: async (uid) => (uid === customer.firebaseUid ? customer : null),
    upsertCustomerFromAuth: async () => ({ customer, isNewCustomer: false }),
    getActiveRequestForCustomer: async () => null,
    createCustomerSession: async (input) => {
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
    findCustomerSessionByHash: async (sidHash) => sessionStore.get(sidHash) ?? null,
    revokeCustomerSessionByHash: async (sidHash, customerId) => {
      const existing = sessionStore.get(sidHash);
      if (!existing || existing.customerId !== customerId || existing.revokedAt !== null) {
        return false;
      }
      existing.revokedAt = new Date();
      return true;
    },
  });

  const requireOperator = createRequireInternalOperator({
    verifyBearerToken: sharedVerifyBearer,
    findActiveInternalOperator: async (_uid, email): Promise<InternalOperatorRow | null> => {
      if (email.toLowerCase() === 'ops-db@raas.sa') {
        const now = new Date();
        return {
          id: 11,
          firebaseUid: 'ops-uid-11',
          email: 'ops-db@raas.sa',
          role: 'admin',
          isActive: true,
          createdAt: now,
          updatedAt: now,
        };
      }
      return null;
    },
    getEnv: () => prodEnv,
  });

  const opsRouter = express.Router();
  opsRouter.use(requireOperator);
  opsRouter.get('/me', (req, res) => {
    res.json({ ok: true, operator: (req as { operator?: unknown }).operator });
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'raas-p1-auth-'));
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
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

describe('P1-2 Remediation — Firebase Token Revocation & Verified Email Enforcement', () => {
  it('verifyBearerFirebaseToken passes checkRevoked=true in production/unset NODE_ENV and checkRevoked=false only in development', async () => {
    const observedCalls: Array<{ token: string; checkRevoked: boolean }> = [];
    const recorder = async (t: string, checkRevoked = true) => {
      observedCalls.push({ token: t, checkRevoked });
      return {
        uid: 'u1',
        email: 'user@raas.sa',
        email_verified: true,
      } as unknown as DecodedIdToken;
    };

    const prodDecoded = await verifyBearerFirebaseToken('Bearer prod-jwt', recorder, {
      NODE_ENV: 'production',
    });
    const unsetEnvDecoded = await verifyBearerFirebaseToken('Bearer unset-jwt', recorder, {});
    const devDecoded = await verifyBearerFirebaseToken('Bearer dev-jwt', recorder, {
      NODE_ENV: 'development',
    });

    assert.deepEqual(observedCalls, [
      { token: 'prod-jwt', checkRevoked: true },
      { token: 'unset-jwt', checkRevoked: true },
      { token: 'dev-jwt', checkRevoked: false },
    ]);
    assert.equal(hasVerifiedEmailClaim(prodDecoded), true);
    assert.equal(hasVerifiedEmailClaim(unsetEnvDecoded), true);
    assert.equal(hasVerifiedEmailClaim(devDecoded), true);
  });

  it('Development mode (checkRevoked=false) still rejects invalid, expired, wrong-audience, and unverified-email tokens', async () => {
    const devEnv: NodeJS.ProcessEnv = { NODE_ENV: 'development' };

    // 1. Real Firebase Admin SDK check (no mock) under NODE_ENV=development rejects forged/wrong-audience JWTs with 401 (never 503)
    const forgedJwt =
      'eyJhbGciOiJSUzI1NiIsImtpZCI6ImZha2Uta2lkIn0.' +
      Buffer.from(
        JSON.stringify({
          iss: 'https://securetoken.google.com/wrong-project',
          aud: 'wrong-project',
          sub: 'u1',
          iat: 1700000000,
          exp: 9999999999,
        }),
      ).toString('base64url') +
      '.ZmFrZS1zaWduYXR1cmU';

    await assert.rejects(
      () => verifyBearerFirebaseToken(`Bearer ${forgedJwt}`, undefined, devEnv),
      (err: unknown) =>
        err instanceof FirebaseAuthVerificationError &&
        err.statusCode === 401 &&
        err.code === 'INVALID_TOKEN',
    );

    // 2. Expired and wrong-audience/invalid-id-token errors mapped with checkRevoked=false
    await assert.rejects(
      () =>
        verifyBearerFirebaseToken(
          'Bearer expired-dev-jwt',
          async (_t, checkRevoked) => {
            assert.equal(checkRevoked, false);
            throw makeFirebaseError('auth/id-token-expired', 'Firebase ID token has expired.');
          },
          devEnv,
        ),
      (err: unknown) =>
        err instanceof FirebaseAuthVerificationError &&
        err.statusCode === 401 &&
        err.code === 'TOKEN_EXPIRED',
    );

    await assert.rejects(
      () =>
        verifyBearerFirebaseToken(
          'Bearer wrong-aud-dev-jwt',
          async (_t, checkRevoked) => {
            assert.equal(checkRevoked, false);
            throw makeFirebaseError(
              'auth/invalid-id-token',
              'Firebase ID token has incorrect "aud" (audience) claim.',
            );
          },
          devEnv,
        ),
      (err: unknown) =>
        err instanceof FirebaseAuthVerificationError &&
        err.statusCode === 401 &&
        err.code === 'INVALID_TOKEN',
    );

    // 3. Unverified email remains rejected in NODE_ENV=development without creating a DB customer row
    let upsertCalled = false;
    const mw = createRequireCustomerAuth({
      getEnv: () => devEnv,
      verifyBearerToken: (authHeader) =>
        verifyBearerFirebaseToken(
          authHeader,
          async (_t, checkRevoked) => {
            assert.equal(checkRevoked, false);
            return {
              uid: 'u-dev-unverified',
              email: 'unverified-dev@example.com',
              email_verified: false,
            } as unknown as DecodedIdToken;
          },
          devEnv,
        ),
      getCustomerByUid: async () => null,
      upsertCustomerFromAuth: async () => {
        upsertCalled = true;
        return { customer: makeCustomerRow(), isNewCustomer: true };
      },
    });

    let statusCode = 0;
    let body: unknown = null;
    await mw(
      { headers: { authorization: 'Bearer dev-unverified' }, method: 'GET' } as never,
      {
        status(code: number) {
          statusCode = code;
          return this;
        },
        json(payload: unknown) {
          body = payload;
          return this;
        },
      } as never,
      () => {
        assert.fail('next() must not be called for unverified email in development');
      },
    );

    assert.equal(statusCode, 401);
    assert.equal((body as { code: string }).code, 'EMAIL_NOT_VERIFIED');
    assert.equal(upsertCalled, false);
  });

  it('1. Valid token with verified email succeeds on customer session creation, customer Bearer API, and active operator API', async () => {
    const srv = await startAuthTestServer(async (token, checkRevoked) => {
      assert.equal(checkRevoked, true);
      if (token === 'customer-valid') {
        return {
          uid: 'cust-uid-7',
          email: 'customer@saudi-biz.sa',
          email_verified: true,
        } as unknown as DecodedIdToken;
      }
      if (token === 'ops-valid') {
        return {
          uid: 'ops-uid-11',
          email: 'ops-db@raas.sa',
          email_verified: true,
        } as unknown as DecodedIdToken;
      }
      throw makeFirebaseError('auth/invalid-id-token', 'bad token');
    });

    try {
      const sessionRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer customer-valid',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(sessionRes.status, 200);

      const bearerMeRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        method: 'GET',
        headers: {
          Authorization: 'Bearer customer-valid',
        },
      });
      assert.equal(bearerMeRes.status, 200);

      // Customer token must still be denied on operator endpoint
      const customerOnOpsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
        method: 'GET',
        headers: {
          Authorization: 'Bearer customer-valid',
        },
      });
      assert.equal(customerOnOpsRes.status, 403);

      // Active operator token succeeds on operator endpoint
      const opsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
        method: 'GET',
        headers: {
          Authorization: 'Bearer ops-valid',
        },
      });
      assert.equal(opsRes.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('2 & 3. Rejects tokens with email_verified=false or missing email_verified on customer session creation, customer Bearer API, and ops API', async () => {
    const srv = await startAuthTestServer(async (token, checkRevoked) => {
      assert.equal(checkRevoked, true);
      if (token === 'unverified-false') {
        return {
          uid: 'cust-uid-7',
          email: 'customer@saudi-biz.sa',
          email_verified: false,
        } as unknown as DecodedIdToken;
      }
      if (token === 'unverified-missing') {
        return {
          uid: 'ops-uid-11',
          email: 'ops-db@raas.sa',
        } as unknown as DecodedIdToken;
      }
      throw makeFirebaseError('auth/invalid-id-token', 'bad');
    });

    try {
      for (const tok of ['unverified-false', 'unverified-missing']) {
        const sessionRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tok}`,
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(sessionRes.status, 401);
        assert.equal(((await sessionRes.json()) as { code: string }).code, 'EMAIL_NOT_VERIFIED');

        const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${tok}`,
          },
        });
        assert.equal(meRes.status, 401);
        assert.equal(((await meRes.json()) as { code: string }).code, 'EMAIL_NOT_VERIFIED');

        const opsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${tok}`,
          },
        });
        assert.equal(opsRes.status, 401);
        assert.equal(((await opsRes.json()) as { code: string }).code, 'OPS_UNAUTHENTICATED');
      }
    } finally {
      await srv.close();
    }
  });

  it('4 & 5. Safely rejects revoked, disabled, and expired tokens without exposing Firebase internals', async () => {
    const srv = await startAuthTestServer(async (token, checkRevoked) => {
      assert.equal(checkRevoked, true);
      if (token === 'revoked') {
        throw makeFirebaseError('auth/id-token-revoked', 'Firebase internal: token revoked at 123456 for uid xyz');
      }
      if (token === 'disabled') {
        throw makeFirebaseError('auth/user-disabled', 'Firebase internal: user disabled');
      }
      if (token === 'expired') {
        throw makeFirebaseError('auth/id-token-expired', 'Firebase internal: exp 123456 < now');
      }
      throw makeFirebaseError('auth/invalid-id-token', 'internal details');
    });

    try {
      const cases = [
        { token: 'revoked', expectedCode: 'TOKEN_REVOKED' },
        { token: 'disabled', expectedCode: 'USER_DISABLED' },
        { token: 'expired', expectedCode: 'TOKEN_EXPIRED' },
      ];

      for (const c of cases) {
        const sessionRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${c.token}`,
            Origin: TRUSTED_ORIGIN,
          },
        });
        assert.equal(sessionRes.status, 401);
        const sessionBody = (await sessionRes.json()) as { error: string; code: string };
        assert.equal(sessionBody.code, c.expectedCode);
        assert.equal(sessionBody.error.includes('Firebase internal'), false);

        const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
          method: 'GET',
          headers: { Authorization: `Bearer ${c.token}` },
        });
        assert.equal(meRes.status, 401);
        assert.equal(((await meRes.json()) as { code: string }).code, c.expectedCode);

        const opsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
          method: 'GET',
          headers: { Authorization: `Bearer ${c.token}` },
        });
        assert.equal(opsRes.status, 401);
        const opsBody = (await opsRes.json()) as { error: string; code: string };
        assert.equal(opsBody.code, 'OPS_AUTH_ERROR');
        assert.equal(opsBody.error.includes('Firebase internal'), false);
      }
    } finally {
      await srv.close();
    }
  });

  it('6 & 7. Fails closed on Firebase verification service failure for both customer and operator routes without leaking internals', async () => {
    const srv = await startAuthTestServer(async (_token, checkRevoked) => {
      assert.equal(checkRevoked, true);
      throw makeFirebaseError(
        'app/invalid-credential',
        'Failed to fetch ADC metadata from http://169.254.169.254/computeMetadata/v1',
      );
    });

    try {
      const sessionRes = await fetch(`${srv.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer any-token',
          Origin: TRUSTED_ORIGIN,
        },
      });
      assert.equal(sessionRes.status, 503);
      const sessionBody = (await sessionRes.json()) as { error: string; code: string };
      assert.equal(sessionBody.code, 'AUTH_VERIFICATION_UNAVAILABLE');
      assert.equal(sessionBody.error.includes('169.254.169.254'), false);

      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        method: 'GET',
        headers: { Authorization: 'Bearer any-token' },
      });
      assert.equal(meRes.status, 503);
      assert.equal(((await meRes.json()) as { code: string }).code, 'AUTH_VERIFICATION_UNAVAILABLE');

      const opsRes = await fetch(`${srv.baseUrl}/api/ops/me`, {
        method: 'GET',
        headers: { Authorization: 'Bearer any-token' },
      });
      assert.equal(opsRes.status, 503);
      const opsBody = (await opsRes.json()) as { error: string; code: string };
      assert.equal(opsBody.code, 'OPS_AUTH_UNAVAILABLE');
      assert.equal(opsBody.error.includes('169.254.169.254'), false);
    } finally {
      await srv.close();
    }
  });

  it('Direct verifyBearerFirebaseToken throws FirebaseAuthVerificationError on revoked/expired/service errors', async () => {
    await assert.rejects(
      () =>
        verifyBearerFirebaseToken('Bearer secret-jwt', async () => {
          throw makeFirebaseError('auth/id-token-revoked', 'revoked');
        }),
      (err: unknown) =>
        err instanceof FirebaseAuthVerificationError &&
        err.statusCode === 401 &&
        err.code === 'TOKEN_REVOKED',
    );

    await assert.rejects(
      () =>
        verifyBearerFirebaseToken('Bearer secret-jwt', async () => {
          throw new Error('ECONNRESET metadata');
        }),
      (err: unknown) =>
        err instanceof FirebaseAuthVerificationError &&
        err.statusCode === 503 &&
        err.code === 'AUTH_VERIFICATION_UNAVAILABLE',
    );
  });

  it('Customer middleware rejects unverified email without creating DB customer row', async () => {
    let upsertCalled = false;
    const mw = createRequireCustomerAuth({
      verifyBearerToken: async () =>
        ({
          uid: 'u-unverified',
          email: 'unverified@example.com',
          email_verified: false,
        }) as unknown as DecodedIdToken,
      getCustomerByUid: async () => null,
      upsertCustomerFromAuth: async () => {
        upsertCalled = true;
        return { customer: makeCustomerRow(), isNewCustomer: true };
      },
    });

    let statusCode = 0;
    let body: unknown = null;
    await mw(
      { headers: { authorization: 'Bearer tok' }, method: 'GET' } as never,
      {
        status(code: number) {
          statusCode = code;
          return this;
        },
        json(payload: unknown) {
          body = payload;
          return this;
        },
      } as never,
      () => {
        assert.fail('next() must not be called for unverified email');
      },
    );

    assert.equal(statusCode, 401);
    assert.equal((body as { code: string }).code, 'EMAIL_NOT_VERIFIED');
    assert.equal(upsertCalled, false);
  });
});
