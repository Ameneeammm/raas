import crypto from 'node:crypto';
import { Router } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import {
  createRequireCustomerAuth,
  FirebaseAuthVerificationError,
  hasVerifiedEmailClaim,
  verifyBearerFirebaseToken,
  type CustomerAuthRequest,
} from '../../auth/middleware.ts';
import {
  createPortalRateLimiters,
  getClientIpFromRequest,
  sendRateLimitExceeded,
  type BoundedTokenBucketLimiter,
  type PortalRateLimiters,
} from '../../auth/rateLimit.ts';
import {
  clearCustomerSessionCookie,
  createCsrfToken,
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
  hashSessionId,
  parseCookies,
  setCustomerSessionCookie,
  signCustomerSession,
  verifyCsrfToken,
  verifyCustomerSession,
  verifyTrustedOrigin,
} from '../../auth/session.ts';
import {
  getActiveRequestForCustomer,
  getCustomerByUid,
  upsertCustomerFromAuth,
  type UpsertCustomerInput,
  type UpsertCustomerResult,
} from '../../db/repositories/customerRepo.ts';
import {
  createCustomerSessionRecord,
  findCustomerSessionByHash,
  maintainCustomerSessions,
  revokeCustomerSessionByHash,
  type CreateCustomerSessionInput,
  type MaintainCustomerSessionsInput,
  type MaintainCustomerSessionsResult,
} from '../../db/repositories/customerSessionRepo.ts';
import {
  evaluateTestMode,
  REQUIRED_DEV_DB_NAME,
  REQUIRED_DEV_NODE_ENV,
  TEST_MODE_BANNER_TEXT,
  TEST_MODE_HEADER_NAME,
  type TestModeEvaluation,
} from '../../config/testMode.ts';
import {
  cancelCustomerProfileRequest,
  createCustomerProfileRequest,
  DuplicateActiveRequestError,
  getProfileRequestByIdForCustomer,
  type CreateCustomerProfileRequestInput,
} from '../../db/repositories/profileRequestRepo.ts';
import type { CustomerRow, CustomerSessionRow, ProfileRequestRow } from '../../db/schema.ts';
import {
  BusinessTypeEnum,
  CreateProfileRequestInputSchema,
  RequestStatusEnum,
  type CustomerSessionResponse,
  type ProfileRequestSummary,
  type TestModeStatus,
} from '../../shared/contracts.ts';

function serializeCustomer(row: CustomerRow) {
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName ?? null,
    photoUrl: row.photoUrl ?? null,
    locale: row.locale,
    createdAt: row.createdAt.toISOString(),
    lastLoginAt: row.lastLoginAt.toISOString(),
  };
}

function serializeRequestSummary(row: ProfileRequestRow | null): ProfileRequestSummary | null {
  if (!row) return null;
  const parsedStatus = RequestStatusEnum.safeParse(row.status);
  const parsedBusinessType = BusinessTypeEnum.safeParse(row.businessType);
  return {
    id: row.id,
    status: parsedStatus.success ? parsedStatus.data : 'draft',
    businessName: row.businessName ?? null,
    businessCategory: row.businessCategory ?? null,
    businessType: parsedBusinessType.success ? parsedBusinessType.data : null,
    city: row.city ?? null,
    district: row.district ?? null,
    addressOrServiceArea: row.addressOrServiceArea ?? null,
    phone: row.phone ?? null,
    workingHours: row.workingHours ?? null,
    websiteUrl: row.websiteUrl ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export const EXPECTED_FIREBASE_UID_HEADER = 'x-expected-firebase-uid';

function constantTimeStringEqual(left: string, right: string): boolean {
  const leftDigest = crypto.createHash('sha256').update(left, 'utf8').digest();
  const rightDigest = crypto.createHash('sha256').update(right, 'utf8').digest();
  return crypto.timingSafeEqual(leftDigest, rightDigest);
}

export interface PortalRouterDeps {
  verifyBearerToken?: (authHeader: string | undefined) => Promise<DecodedIdToken | null>;
  getCustomerByUid?: (uid: string) => Promise<CustomerRow | null>;
  upsertCustomerFromAuth?: (input: UpsertCustomerInput) => Promise<UpsertCustomerResult>;
  getActiveRequestForCustomer?: (customerId: number) => Promise<ProfileRequestRow | null>;
  createCustomerProfileRequest?: (
    input: CreateCustomerProfileRequestInput,
  ) => Promise<ProfileRequestRow>;
  getProfileRequestByIdForCustomer?: (
    requestId: number,
    customerId: number,
  ) => Promise<ProfileRequestRow | null>;
  cancelCustomerProfileRequest?: (
    requestId: number,
    customerId: number,
  ) => Promise<ProfileRequestRow | null>;
  createCustomerSession?: (input: CreateCustomerSessionInput) => Promise<CustomerSessionRow>;
  findCustomerSessionByHash?: (sidHash: string) => Promise<CustomerSessionRow | null>;
  revokeCustomerSessionByHash?: (sidHash: string, customerId: number) => Promise<boolean>;
  maintainCustomerSessions?: (
    input: MaintainCustomerSessionsInput,
  ) => Promise<MaintainCustomerSessionsResult>;
  evaluateTestMode?: () => Promise<TestModeEvaluation>;
  getEnv?: () => NodeJS.ProcessEnv;
  rateLimiters?: PortalRateLimiters;
}

export function createPortalRouter(deps: PortalRouterDeps = {}) {
  const verifyBearer = deps.verifyBearerToken ?? verifyBearerFirebaseToken;
  const findCustomerByUid = deps.getCustomerByUid ?? getCustomerByUid;
  const upsertCustomer = deps.upsertCustomerFromAuth ?? upsertCustomerFromAuth;
  const findActiveRequest = deps.getActiveRequestForCustomer ?? getActiveRequestForCustomer;
  const createProfileRequest =
    deps.createCustomerProfileRequest ?? createCustomerProfileRequest;
  const findRequestByIdForCustomer =
    deps.getProfileRequestByIdForCustomer ?? getProfileRequestByIdForCustomer;
  const cancelProfileRequest =
    deps.cancelCustomerProfileRequest ?? cancelCustomerProfileRequest;
  const createSession = deps.createCustomerSession ?? createCustomerSessionRecord;
  const findSessionByHash = deps.findCustomerSessionByHash ?? findCustomerSessionByHash;
  const revokeSessionByHash = deps.revokeCustomerSessionByHash ?? revokeCustomerSessionByHash;
  const maintainSessions = deps.maintainCustomerSessions ?? maintainCustomerSessions;
  const getEnv = deps.getEnv ?? (() => process.env);
  const resolveTestMode = deps.evaluateTestMode ?? (() => evaluateTestMode({ env: getEnv() }));
  const rateLimiters = deps.rateLimiters ?? createPortalRateLimiters();

  const baseAuthDeps = {
    verifyBearerToken: verifyBearer,
    getCustomerByUid: findCustomerByUid,
    upsertCustomerFromAuth: upsertCustomer,
    findCustomerSessionByHash: findSessionByHash,
    getEnv,
    rateLimiters,
  };

  const requireCustomerAuthMe = createRequireCustomerAuth({
    ...baseAuthDeps,
    bearerUidLimiter: rateLimiters.bearerUidMe,
  });
  const requireCustomerAuthReqWrite = createRequireCustomerAuth({
    ...baseAuthDeps,
    bearerUidLimiter: rateLimiters.bearerUidReqWrite,
  });
  const requireCustomerAuthReqRead = createRequireCustomerAuth({
    ...baseAuthDeps,
    bearerUidLimiter: rateLimiters.bearerUidReqRead,
  });
  const requireCustomerAuthTestCancel = createRequireCustomerAuth({
    ...baseAuthDeps,
    bearerUidLimiter: rateLimiters.bearerUidTestCancel,
  });

  function requirePostAuthCustomerLimit(limiter: BoundedTokenBucketLimiter) {
    return (
      req: CustomerAuthRequest,
      res: import('express').Response,
      next: import('express').NextFunction,
    ) => {
      if (!req.customer) {
        return res.status(401).json({
          error: 'يرجى تسجيل الدخول باستخدام Google للمتابعة.',
          code: 'UNAUTHENTICATED',
        });
      }
      const limitResult = limiter.consume(String(req.customer.id));
      if (!limitResult.allowed) {
        return sendRateLimitExceeded(res, limitResult, 'portal');
      }
      return next();
    };
  }

  const router = Router();
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  router.post('/auth/session', async (req, res) => {
    const clientIp = getClientIpFromRequest(req);
    try {
      const env = getEnv();
      const hasOriginOrReferer =
        req.headers.origin !== undefined || req.headers.referer !== undefined;

      if ((env.NODE_ENV === 'production' || hasOriginOrReferer) && !verifyTrustedOrigin(req, env)) {
        const unauthRes = rateLimiters.unauthIp.consume(clientIp);
        if (!unauthRes.allowed) {
          return sendRateLimitExceeded(res, unauthRes, 'portal');
        }
        return res.status(403).json({
          error: 'طلب غير مصرح به من هذا المصدر.',
          code: 'ORIGIN_MISMATCH',
        });
      }

      const failPeek = rateLimiters.authSessionFailIp.peek(clientIp);
      if (!failPeek.allowed) {
        return sendRateLimitExceeded(res, failPeek, 'portal');
      }
      const sessionIpRes = rateLimiters.authSessionIp.consume(clientIp);
      if (!sessionIpRes.allowed) {
        return sendRateLimitExceeded(res, sessionIpRes, 'portal');
      }

      const decoded = await verifyBearer(req.headers.authorization);
      if (!decoded) {
        rateLimiters.authSessionFailIp.consume(clientIp);
        return res.status(401).json({
          error: 'رمز المصادقة مفقود أو غير صالح.',
          code: 'INVALID_ID_TOKEN',
        });
      }

      if (!hasVerifiedEmailClaim(decoded)) {
        rateLimiters.authSessionFailIp.consume(clientIp);
        return res.status(401).json({
          error: 'يلزم تأكيد البريد الإلكتروني لحساب Google قبل المتابعة.',
          code: decoded.email ? 'EMAIL_NOT_VERIFIED' : 'INVALID_ID_TOKEN',
        });
      }

      const uidRes = rateLimiters.authSessionUid.consume(decoded.uid);
      if (!uidRes.allowed) {
        return sendRateLimitExceeded(res, uidRes, 'portal');
      }

      let customer: CustomerRow;
      let isNewCustomer: boolean;
      try {
        const upsertResult = await upsertCustomer({
          firebaseUid: decoded.uid,
          email: decoded.email,
          displayName: decoded.name ?? null,
          photoUrl: decoded.picture ?? null,
        });
        customer = upsertResult.customer;
        isNewCustomer = upsertResult.isNewCustomer;
      } catch {
        return res.status(503).json({
          error: 'تعذر حفظ بيانات الحساب في الوقت الحالي. يرجى المحاولة لاحقاً.',
          code: 'SESSION_PERSIST_FAILED',
        });
      }

      let activeRequest: ProfileRequestRow | null;
      try {
        activeRequest = await findActiveRequest(customer.id);
      } catch {
        console.error('Failed to load active request during session creation');
        return res.status(503).json({
          error: 'تعذر تحميل بيانات الطلب في الوقت الحالي. يرجى المحاولة لاحقاً.',
          code: 'SESSION_CREATE_FAILED',
        });
      }

      const incomingCookies = parseCookies(req.headers.cookie);
      const existingToken = incomingCookies[CUSTOMER_SESSION_COOKIE];
      const existingSessionPayload = existingToken
        ? verifyCustomerSession(existingToken, env)
        : null;

      const { token: sessionToken, payload: sessionPayload } = signCustomerSession(
        customer.firebaseUid,
        customer.id,
        env,
      );
      const newSidHash = hashSessionId(sessionPayload.sid);
      const csrfToken = createCsrfToken(sessionPayload, env);

      const payload: CustomerSessionResponse = {
        customer: serializeCustomer(customer),
        activeRequest: serializeRequestSummary(activeRequest),
        isNewCustomer,
        csrfToken,
      };

      try {
        await createSession({
          customerId: customer.id,
          sidHash: newSidHash,
          createdAt: new Date(sessionPayload.iat * 1000),
          expiresAt: new Date(sessionPayload.exp * 1000),
        });
      } catch {
        return res.status(503).json({
          error: 'تعذر حفظ الجلسة في الوقت الحالي. يرجى المحاولة لاحقاً.',
          code: 'SESSION_PERSIST_FAILED',
        });
      }

      // Only revoke the replaced cookie session AFTER the new session has persisted successfully.
      if (existingSessionPayload) {
        const replacedSidHash = hashSessionId(existingSessionPayload.sid);
        if (replacedSidHash !== newSidHash) {
          try {
            await revokeSessionByHash(replacedSidHash, existingSessionPayload.cid);
          } catch {
            console.warn('Failed to revoke replaced customer session');
          }
        }
      }

      // Non-fatal bounded cleanup & active-session cap enforcement preserving the new session.
      try {
        await maintainSessions({
          customerId: customer.id,
          preserveSidHash: newSidHash,
          now: new Date(),
        });
      } catch {
        console.warn('Failed to maintain customer session limits');
      }

      setCustomerSessionCookie(res, sessionToken);
      return res.status(200).json(payload);
    } catch (error) {
      if (error instanceof FirebaseAuthVerificationError) {
        if (error.statusCode !== 503) {
          rateLimiters.authSessionFailIp.consume(clientIp);
        }
        return res.status(error.statusCode).json({
          error: error.message,
          code: error.code,
        });
      }

      console.warn('Failed to establish customer session');
      return res.status(500).json({
        error: 'حدث خطأ أثناء إنشاء الجلسة. يرجى المحاولة لاحقاً.',
        code: 'SESSION_CREATE_FAILED',
      });
    }
  });

  router.get(
    '/auth/me',
    requireCustomerAuthMe,
    requirePostAuthCustomerLimit(rateLimiters.custMe),
    async (req: CustomerAuthRequest, res) => {
    try {
      const env = getEnv();
      const customer = req.customer!;

      const rawExpectedUidHeader = req.headers[EXPECTED_FIREBASE_UID_HEADER];
      const expectedFirebaseUid =
        typeof rawExpectedUidHeader === 'string' && rawExpectedUidHeader.trim().length > 0
          ? rawExpectedUidHeader.trim()
          : Array.isArray(rawExpectedUidHeader) &&
              typeof rawExpectedUidHeader[0] === 'string' &&
              rawExpectedUidHeader[0].trim().length > 0
            ? rawExpectedUidHeader[0].trim()
            : null;

      if (expectedFirebaseUid !== null) {
        if (
          !req.sessionPayload ||
          !constantTimeStringEqual(req.sessionPayload.uid, expectedFirebaseUid) ||
          !constantTimeStringEqual(customer.firebaseUid, expectedFirebaseUid)
        ) {
          return res.status(401).json({
            error: 'الجلسة الحالية لا تطابق الحساب المحدد.',
            code: 'SESSION_IDENTITY_MISMATCH',
          });
        }
      }

      const activeRequest = await findActiveRequest(customer.id);

      const csrfToken = req.sessionPayload
        ? createCsrfToken(req.sessionPayload, env)
        : null;

      const payload: CustomerSessionResponse = {
        customer: serializeCustomer(customer),
        activeRequest: serializeRequestSummary(activeRequest),
        isNewCustomer: false,
        csrfToken,
      };

      return res.json(payload);
    } catch (error) {
      console.error('Failed to load customer session profile:', error);
      return res.status(500).json({
        error: 'تعذر تحميل بيانات الحساب في الوقت الحالي.',
        code: 'PROFILE_FETCH_FAILED',
      });
    }
  });

  router.post('/auth/logout', async (req, res) => {
    const env = getEnv();
    const clientIp = getClientIpFromRequest(req);

    if (!verifyTrustedOrigin(req, env)) {
      const unauthRes = rateLimiters.unauthIp.consume(clientIp);
      if (!unauthRes.allowed) {
        return sendRateLimitExceeded(res, unauthRes, 'portal');
      }
      return res.status(403).json({
        error: 'طلب غير مصرح به من هذا المصدر.',
        code: 'ORIGIN_MISMATCH',
      });
    }

    const cookies = parseCookies(req.headers.cookie);
    const sessionToken = cookies[CUSTOMER_SESSION_COOKIE];
    if (!sessionToken) {
      const unauthRes = rateLimiters.unauthIp.consume(clientIp);
      if (!unauthRes.allowed) {
        return sendRateLimitExceeded(res, unauthRes, 'portal');
      }
      clearCustomerSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const sessionPayload = verifyCustomerSession(sessionToken, env);
    if (!sessionPayload) {
      const unauthRes = rateLimiters.unauthIp.consume(clientIp);
      if (!unauthRes.allowed) {
        return sendRateLimitExceeded(res, unauthRes, 'portal');
      }
      clearCustomerSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    if (!verifyCsrfToken(sessionPayload, req.headers[CSRF_HEADER_NAME], env)) {
      const unauthRes = rateLimiters.unauthIp.consume(clientIp);
      if (!unauthRes.allowed) {
        return sendRateLimitExceeded(res, unauthRes, 'portal');
      }
      return res.status(403).json({
        error: 'تعذر التحقق من رمز الحماية للجلسة.',
        code: 'CSRF_TOKEN_INVALID',
      });
    }

    const sidHash = hashSessionId(sessionPayload.sid);
    const natRes = rateLimiters.natIp.consume(clientIp);
    if (!natRes.allowed) {
      return sendRateLimitExceeded(res, natRes, 'portal');
    }
    const logoutSidRes = rateLimiters.logoutSid.consume(sidHash);
    if (!logoutSidRes.allowed) {
      return sendRateLimitExceeded(res, logoutSidRes, 'portal');
    }

    try {
      await revokeSessionByHash(sidHash, sessionPayload.cid);
    } catch {
      return res.status(503).json({
        error: 'تعذر إنهاء الجلسة في الوقت الحالي. يرجى المحاولة لاحقاً.',
        code: 'SESSION_REVOCATION_FAILED',
      });
    }

    clearCustomerSessionCookie(res);
    return res.status(200).json({ ok: true });
  });

  router.get(
    '/customer/requests/active',
    requireCustomerAuthReqRead,
    requirePostAuthCustomerLimit(rateLimiters.custReqRead),
    async (req: CustomerAuthRequest, res) => {
      try {
        const customer = req.customer!;
        const activeRequest = await findActiveRequest(customer.id);
        return res.json({
          activeRequest: serializeRequestSummary(activeRequest),
        });
      } catch {
        console.error('Failed to load active request');
        return res.status(503).json({
          error: 'تعذر تحميل بيانات الطلب النشط في الوقت الحالي.',
          code: 'REQUEST_FETCH_FAILED',
        });
      }
    },
  );

  async function handleCreateProfileRequest(req: CustomerAuthRequest, res: import('express').Response) {
    const customer = req.customer!;
    const bodyObj =
      req.body && typeof req.body === 'object' && !Array.isArray(req.body)
        ? (req.body as Record<string, unknown>)
        : {};

    const parsed = CreateProfileRequestInputSchema.safeParse({
      businessName: bodyObj.businessName,
      businessCategory: bodyObj.businessCategory,
      businessType: bodyObj.businessType,
      city: bodyObj.city,
      district: bodyObj.district,
      addressOrServiceArea: bodyObj.addressOrServiceArea,
      phone: bodyObj.phone,
      workingHours: bodyObj.workingHours,
      websiteUrl: bodyObj.websiteUrl,
    });

    if (!parsed.success) {
      const fieldErrors: Record<string, string> = {};
      for (const issue of parsed.error.issues) {
        const key = issue.path[0];
        if (typeof key === 'string' && !fieldErrors[key]) {
          fieldErrors[key] = issue.message;
        }
      }
      const firstMessage =
        Object.values(fieldErrors)[0] ?? 'يرجى التحقق من صحة البيانات المدخلة.';
      return res.status(400).json({
        error: firstMessage,
        code: 'VALIDATION_ERROR',
        fieldErrors,
      });
    }

    try {
      const created = await createProfileRequest({
        customerId: customer.id,
        ...parsed.data,
      });

      return res.status(201).json({
        activeRequest: serializeRequestSummary(created),
      });
    } catch (error) {
      if (error instanceof DuplicateActiveRequestError) {
        return res.status(409).json({
          error:
            'لديك طلب نشط مسجل مسبقاً، ولا يمكن إرسال أكثر من طلب نشط في نفس الوقت.',
          code: 'DUPLICATE_ACTIVE_REQUEST',
        });
      }

      console.error('Failed to persist customer profile request');
      return res.status(503).json({
        error: 'تعذر حفظ طلب المنشأة في الوقت الحالي. يرجى المحاولة لاحقاً.',
        code: 'REQUEST_CREATE_FAILED',
      });
    }
  }

  async function requireDevelopmentTestMode(
    _req: CustomerAuthRequest,
    res: import('express').Response,
    next: import('express').NextFunction,
  ) {
    const testStatus = await resolveTestMode();
    if (!testStatus.enabled) {
      return res.status(403).json({
        error: 'وضع الاختبار غير متاح في هذه البيئة.',
        code: 'TEST_MODE_DISABLED',
      });
    }
    return next();
  }

  router.get('/test-mode/status', async (req, res) => {
    const env = getEnv();
    if (env.NODE_ENV?.trim() !== REQUIRED_DEV_NODE_ENV) {
      return res.status(404).json({
        error: 'المسار المطلوب غير موجود.',
        code: 'API_NOT_FOUND',
      });
    }

    const statusIpRes = rateLimiters.testStatusIp.consume(getClientIpFromRequest(req));
    if (!statusIpRes.allowed) {
      return sendRateLimitExceeded(res, statusIpRes, 'portal');
    }

    const testStatus = await resolveTestMode();
    if (!testStatus.enabled) {
      const payload: TestModeStatus = {
        enabled: false,
        databaseName: null,
        bannerText: null,
      };
      return res.status(200).json(payload);
    }

    const payload: TestModeStatus = {
      enabled: true,
      databaseName: REQUIRED_DEV_DB_NAME,
      bannerText: TEST_MODE_BANNER_TEXT,
    };
    return res.status(200).json(payload);
  });

  router.post(
    '/customer/requests',
    requireCustomerAuthReqWrite,
    requirePostAuthCustomerLimit(rateLimiters.custReqWrite),
    async (req: CustomerAuthRequest, res, next) => {
      if (req.headers[TEST_MODE_HEADER_NAME] !== undefined) {
        const testStatus = await resolveTestMode();
        if (!testStatus.enabled) {
          return res.status(403).json({
            error: 'وضع الاختبار غير متاح في هذه البيئة.',
            code: 'TEST_MODE_DISABLED',
          });
        }
      }
      return next();
    },
    handleCreateProfileRequest,
  );

  router.post(
    '/test-mode/requests',
    requireCustomerAuthReqWrite,
    requirePostAuthCustomerLimit(rateLimiters.custReqWrite),
    requireDevelopmentTestMode,
    handleCreateProfileRequest,
  );

  router.post(
    '/test-mode/requests/:id/cancel',
    requireCustomerAuthTestCancel,
    requirePostAuthCustomerLimit(rateLimiters.testCancel),
    requireDevelopmentTestMode,
    async (req: CustomerAuthRequest, res) => {
      const rawId = typeof req.params.id === 'string' ? req.params.id.trim() : '';
      if (!/^\d+$/.test(rawId)) {
        return res.status(400).json({
          error: 'معرّف الطلب غير صالح.',
          code: 'INVALID_REQUEST_ID',
        });
      }

      const requestId = Number(rawId);
      if (!Number.isSafeInteger(requestId) || requestId <= 0) {
        return res.status(400).json({
          error: 'معرّف الطلب غير صالح.',
          code: 'INVALID_REQUEST_ID',
        });
      }

      try {
        const customer = req.customer!;
        const cancelled = await cancelProfileRequest(requestId, customer.id);
        if (!cancelled) {
          return res.status(404).json({
            error: 'الطلب المطلوب غير موجود أو تم إلغاؤه مسبقاً.',
            code: 'REQUEST_NOT_FOUND',
          });
        }

        return res.status(200).json({
          cancelledRequest: serializeRequestSummary(cancelled),
        });
      } catch {
        console.error('Failed to cancel customer profile request in test mode');
        return res.status(503).json({
          error: 'تعذر إلغاء الطلب التجريبي في الوقت الحالي.',
          code: 'REQUEST_CANCEL_FAILED',
        });
      }
    },
  );

  router.get(
    '/customer/requests/:id',
    requireCustomerAuthReqRead,
    requirePostAuthCustomerLimit(rateLimiters.custReqRead),
    async (req: CustomerAuthRequest, res) => {
      const rawId = typeof req.params.id === 'string' ? req.params.id.trim() : '';
      if (!/^\d+$/.test(rawId)) {
        return res.status(400).json({
          error: 'معرّف الطلب غير صالح.',
          code: 'INVALID_REQUEST_ID',
        });
      }

      const requestId = Number(rawId);
      if (!Number.isSafeInteger(requestId) || requestId <= 0) {
        return res.status(400).json({
          error: 'معرّف الطلب غير صالح.',
          code: 'INVALID_REQUEST_ID',
        });
      }

      try {
        const customer = req.customer!;
        const found = await findRequestByIdForCustomer(requestId, customer.id);
        if (!found) {
          return res.status(404).json({
            error: 'الطلب المطلوب غير موجود.',
            code: 'REQUEST_NOT_FOUND',
          });
        }

        return res.json({
          request: serializeRequestSummary(found),
        });
      } catch {
        console.error('Failed to load customer request by id');
        return res.status(503).json({
          error: 'تعذر تحميل بيانات الطلب في الوقت الحالي.',
          code: 'REQUEST_FETCH_FAILED',
        });
      }
    },
  );

  return router;
}

export const portalRouter = createPortalRouter();
