import type { NextFunction, Request, Response } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import {
  getCustomerByUid,
  upsertCustomerFromAuth,
  type UpsertCustomerInput,
  type UpsertCustomerResult,
} from '../db/repositories/customerRepo.ts';
import { findCustomerSessionByHash } from '../db/repositories/customerSessionRepo.ts';
import type { CustomerRow, CustomerSessionRow } from '../db/schema.ts';
import { adminAuth } from '../lib/firebase-admin.ts';
import {
  createPortalRateLimiters,
  getClientIpFromRequest,
  sendRateLimitExceeded,
  type BoundedTokenBucketLimiter,
  type PortalRateLimiters,
} from './rateLimit.ts';
import {
  CSRF_HEADER_NAME,
  CUSTOMER_SESSION_COOKIE,
  hashSessionId,
  parseCookies,
  verifyCsrfToken,
  verifyCustomerSession,
  verifyTrustedOrigin,
  type SignedSessionPayload,
} from './session.ts';

export interface CustomerAuthRequest extends Request {
  customer?: CustomerRow;
  firebaseUid?: string;
  sessionPayload?: SignedSessionPayload;
}

export class FirebaseAuthVerificationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'FirebaseAuthVerificationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export type VerifyIdTokenFn = (
  idToken: string,
  checkRevoked?: boolean,
) => Promise<DecodedIdToken>;

function extractFirebaseErrorCode(error: unknown): string {
  if (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof (error as { code?: unknown }).code === 'string'
  ) {
    return (error as { code: string }).code;
  }
  return 'unknown';
}

const CLIENT_TOKEN_ERROR_MAP = new Map<
  string,
  { code: string; message: string }
>([
  [
    'auth/id-token-revoked',
    {
      code: 'TOKEN_REVOKED',
      message: 'انتهت صلاحية الجلسة أو تم إلغاؤها. يرجى تسجيل الدخول مرة أخرى.',
    },
  ],
  [
    'auth/user-disabled',
    {
      code: 'USER_DISABLED',
      message: 'هذا الحساب معطّل حالياً. يرجى التواصل مع الدعم.',
    },
  ],
  [
    'auth/id-token-expired',
    {
      code: 'TOKEN_EXPIRED',
      message: 'انتهت صلاحية رمز الدخول. يرجى تسجيل الدخول مرة أخرى.',
    },
  ],
  [
    'auth/invalid-id-token',
    {
      code: 'INVALID_TOKEN',
      message: 'رمز الدخول غير صالح. يرجى تسجيل الدخول مرة أخرى.',
    },
  ],
  [
    'auth/argument-error',
    {
      code: 'INVALID_TOKEN',
      message: 'رمز الدخول غير صالح. يرجى تسجيل الدخول مرة أخرى.',
    },
  ],
]);

export function hasVerifiedEmailClaim(
  decoded: Pick<DecodedIdToken, 'email' | 'email_verified'> | null | undefined,
): decoded is DecodedIdToken & { email: string; email_verified: true } {
  return Boolean(
    decoded &&
      typeof decoded.email === 'string' &&
      decoded.email.trim().length > 0 &&
      decoded.email_verified === true,
  );
}

export async function verifyBearerFirebaseToken(
  authHeader: string | undefined,
  verifyIdTokenFn: VerifyIdTokenFn = (t, checkRevoked) =>
    adminAuth.verifyIdToken(t, checkRevoked),
  env: NodeJS.ProcessEnv = process.env,
): Promise<DecodedIdToken | null> {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    return null;
  }

  // In AI Studio Development Preview, sandbox project ADC lacks identitytoolkit.googleapis.com
  // for checkRevoked=true lookups. Keep signature, issuer, audience, expiry, and email_verified
  // validation intact, and enforce checkRevoked=true in production (and fail-closed default).
  const checkRevoked = env.NODE_ENV?.trim() !== 'development';

  try {
    return await verifyIdTokenFn(token, checkRevoked);
  } catch (error) {
    const firebaseCode = extractFirebaseErrorCode(error);
    // Log only the sanitized error code, never the token, user PII, or raw error payload.
    console.warn('Firebase ID token verification failed:', { code: firebaseCode });

    const mapped = CLIENT_TOKEN_ERROR_MAP.get(firebaseCode);
    if (mapped) {
      throw new FirebaseAuthVerificationError(mapped.code, 401, mapped.message);
    }

    throw new FirebaseAuthVerificationError(
      'AUTH_VERIFICATION_UNAVAILABLE',
      503,
      'تعذر التحقق من الهوية في الوقت الحالي. يرجى المحاولة لاحقاً.',
    );
  }
}

export type CustomerAuthRateLimitDeps = Pick<
  PortalRateLimiters,
  'unauthIp' | 'natIp' | 'revokedSid' | 'preDbSid' | 'bearerIp' | 'bearerFailIp'
>;

export interface CustomerAuthMiddlewareDeps {
  verifyBearerToken?: (authHeader: string | undefined) => Promise<DecodedIdToken | null>;
  getCustomerByUid?: (uid: string) => Promise<CustomerRow | null>;
  upsertCustomerFromAuth?: (input: UpsertCustomerInput) => Promise<UpsertCustomerResult>;
  findCustomerSessionByHash?: (sidHash: string) => Promise<CustomerSessionRow | null>;
  getEnv?: () => NodeJS.ProcessEnv;
  rateLimiters?: CustomerAuthRateLimitDeps;
  bearerUidLimiter?: BoundedTokenBucketLimiter;
}

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function createRequireCustomerAuth(deps: CustomerAuthMiddlewareDeps = {}) {
  const getEnv = deps.getEnv ?? (() => process.env);
  const verifyBearer =
    deps.verifyBearerToken ??
    ((authHeader: string | undefined) => verifyBearerFirebaseToken(authHeader, undefined, getEnv()));
  const findCustomerByUid = deps.getCustomerByUid ?? getCustomerByUid;
  const upsertCustomer = deps.upsertCustomerFromAuth ?? upsertCustomerFromAuth;
  const findSessionByHash = deps.findCustomerSessionByHash ?? findCustomerSessionByHash;
  const rateLimiters = deps.rateLimiters;
  const bearerUidLimiter = deps.bearerUidLimiter;

  return async function requireCustomerAuth(
    req: CustomerAuthRequest,
    res: Response,
    next: NextFunction,
  ) {
    const clientIp = getClientIpFromRequest(req);
    try {
      const env = getEnv();
      const authHeader = req.headers.authorization;

      if (authHeader && authHeader.startsWith('Bearer ')) {
        if (rateLimiters) {
          const failPeek = rateLimiters.bearerFailIp.peek(clientIp);
          if (!failPeek.allowed) {
            return sendRateLimitExceeded(res, failPeek, 'portal');
          }
          const bearerIpRes = rateLimiters.bearerIp.consume(clientIp);
          if (!bearerIpRes.allowed) {
            return sendRateLimitExceeded(res, bearerIpRes, 'portal');
          }
        }

        const decoded = await verifyBearer(authHeader);
        if (!decoded) {
          rateLimiters?.bearerFailIp.consume(clientIp);
          return res.status(401).json({
            error: 'جلسة الدخول غير صالحة. يرجى تسجيل الدخول مرة أخرى.',
            code: 'INVALID_TOKEN',
          });
        }

        if (!hasVerifiedEmailClaim(decoded)) {
          rateLimiters?.bearerFailIp.consume(clientIp);
          return res.status(401).json({
            error: 'يلزم تأكيد البريد الإلكتروني لحساب Google قبل المتابعة.',
            code: decoded.email ? 'EMAIL_NOT_VERIFIED' : 'INVALID_TOKEN',
          });
        }

        if (bearerUidLimiter) {
          const uidRes = bearerUidLimiter.consume(decoded.uid);
          if (!uidRes.allowed) {
            return sendRateLimitExceeded(res, uidRes, 'portal');
          }
        }

        let existing: CustomerRow | null;
        try {
          existing = await findCustomerByUid(decoded.uid);
        } catch {
          return res.status(503).json({
            error: 'تعذر التحقق من بيانات الحساب في الوقت الحالي. يرجى المحاولة لاحقاً.',
            code: 'CUSTOMER_LOOKUP_UNAVAILABLE',
          });
        }

        if (existing) {
          req.customer = existing;
          req.firebaseUid = decoded.uid;
          return next();
        }

        let customer: CustomerRow;
        try {
          const result = await upsertCustomer({
            firebaseUid: decoded.uid,
            email: decoded.email,
            displayName: decoded.name ?? null,
            photoUrl: decoded.picture ?? null,
          });
          customer = result.customer;
        } catch {
          return res.status(503).json({
            error: 'تعذر حفظ بيانات الحساب في الوقت الحالي. يرجى المحاولة لاحقاً.',
            code: 'CUSTOMER_PERSIST_UNAVAILABLE',
          });
        }

        req.customer = customer;
        req.firebaseUid = decoded.uid;
        return next();
      }

      const cookies = parseCookies(req.headers.cookie);
      const sessionToken = cookies[CUSTOMER_SESSION_COOKIE];
      if (!sessionToken) {
        if (rateLimiters) {
          const unauthRes = rateLimiters.unauthIp.consume(clientIp);
          if (!unauthRes.allowed) {
            return sendRateLimitExceeded(res, unauthRes, 'portal');
          }
        }
        return res.status(401).json({
          error: 'يرجى تسجيل الدخول باستخدام Google للمتابعة.',
          code: 'UNAUTHENTICATED',
        });
      }

      const isMutation = STATE_CHANGING_METHODS.has(req.method.toUpperCase());
      if (isMutation && !verifyTrustedOrigin(req, env)) {
        if (rateLimiters) {
          const unauthRes = rateLimiters.unauthIp.consume(clientIp);
          if (!unauthRes.allowed) {
            return sendRateLimitExceeded(res, unauthRes, 'portal');
          }
        }
        return res.status(403).json({
          error: 'طلب غير مصرح به من هذا المصدر.',
          code: 'ORIGIN_MISMATCH',
        });
      }

      const sessionPayload = verifyCustomerSession(sessionToken, env);
      if (!sessionPayload) {
        if (rateLimiters) {
          const unauthRes = rateLimiters.unauthIp.consume(clientIp);
          if (!unauthRes.allowed) {
            return sendRateLimitExceeded(res, unauthRes, 'portal');
          }
        }
        return res.status(401).json({
          error: 'انتهت صلاحية الجلسة. يرجى تسجيل الدخول مجدداً.',
          code: 'SESSION_EXPIRED',
        });
      }

      if (isMutation && !verifyCsrfToken(sessionPayload, req.headers[CSRF_HEADER_NAME], env)) {
        if (rateLimiters) {
          const unauthRes = rateLimiters.unauthIp.consume(clientIp);
          if (!unauthRes.allowed) {
            return sendRateLimitExceeded(res, unauthRes, 'portal');
          }
        }
        return res.status(403).json({
          error: 'تعذر التحقق من رمز الحماية للجلسة. يرجى تحديث الصفحة والمحاولة مجدداً.',
          code: 'CSRF_TOKEN_INVALID',
        });
      }

      const sidHash = hashSessionId(sessionPayload.sid);

      // Pre-DB limiters run strictly AFTER stateless HMAC/CSRF verification and BEFORE PostgreSQL queries.
      if (rateLimiters) {
        const natRes = rateLimiters.natIp.consume(clientIp);
        if (!natRes.allowed) {
          return sendRateLimitExceeded(res, natRes, 'portal');
        }
        const revokedPeek = rateLimiters.revokedSid.peek(sidHash);
        if (!revokedPeek.allowed) {
          return sendRateLimitExceeded(res, revokedPeek, 'portal');
        }
        const preDbRes = rateLimiters.preDbSid.consume(sidHash);
        if (!preDbRes.allowed) {
          return sendRateLimitExceeded(res, preDbRes, 'portal');
        }
      }

      let dbSession: CustomerSessionRow | null;
      try {
        dbSession = await findSessionByHash(sidHash);
      } catch {
        return res.status(503).json({
          error: 'تعذر التحقق من الجلسة في الوقت الحالي. يرجى المحاولة لاحقاً.',
          code: 'SESSION_VERIFICATION_UNAVAILABLE',
        });
      }

      if (!dbSession || dbSession.customerId !== sessionPayload.cid) {
        rateLimiters?.revokedSid.consume(sidHash);
        return res.status(401).json({
          error: 'تعذر التحقق من الجلسة الحالية. يرجى تسجيل الدخول مجدداً.',
          code: 'SESSION_INVALID',
        });
      }

      if (dbSession.revokedAt !== null) {
        rateLimiters?.revokedSid.consume(sidHash);
        return res.status(401).json({
          error: 'تم إنهاء هذه الجلسة. يرجى تسجيل الدخول مجدداً.',
          code: 'SESSION_REVOKED',
        });
      }

      if (dbSession.expiresAt.getTime() <= Date.now()) {
        rateLimiters?.revokedSid.consume(sidHash);
        return res.status(401).json({
          error: 'انتهت صلاحية الجلسة. يرجى تسجيل الدخول مجدداً.',
          code: 'SESSION_EXPIRED',
        });
      }

      let customer: CustomerRow | null;
      try {
        customer = await findCustomerByUid(sessionPayload.uid);
      } catch {
        return res.status(503).json({
          error: 'تعذر التحقق من الجلسة في الوقت الحالي. يرجى المحاولة لاحقاً.',
          code: 'SESSION_VERIFICATION_UNAVAILABLE',
        });
      }

      if (!customer || customer.id !== sessionPayload.cid || customer.id !== dbSession.customerId) {
        rateLimiters?.revokedSid.consume(sidHash);
        return res.status(401).json({
          error: 'تعذر التحقق من الجلسة الحالية. يرجى تسجيل الدخول مجدداً.',
          code: 'SESSION_INVALID',
        });
      }

      req.customer = customer;
      req.firebaseUid = customer.firebaseUid;
      req.sessionPayload = sessionPayload;
      return next();
    } catch (error) {
      if (error instanceof FirebaseAuthVerificationError) {
        if (error.statusCode !== 503) {
          rateLimiters?.bearerFailIp.consume(clientIp);
        }
        return res.status(error.statusCode).json({
          error: error.message,
          code: error.code,
        });
      }

      console.warn('Customer authentication error');
      return res.status(401).json({
        error: 'تعذر التحقق من الهوية. يرجى تسجيل الدخول مرة أخرى.',
        code: 'AUTH_ERROR',
      });
    }
  };
}

export const requireCustomerAuth = createRequireCustomerAuth({
  rateLimiters: createPortalRateLimiters(),
});
