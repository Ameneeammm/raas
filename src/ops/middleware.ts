import type { NextFunction, Request, Response } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import {
  FirebaseAuthVerificationError,
  hasVerifiedEmailClaim,
  verifyBearerFirebaseToken,
} from '../auth/middleware.ts';
import {
  createOpsRateLimiters,
  getClientIpFromRequest,
  sendRateLimitExceeded,
  type OpsRateLimiters,
} from '../auth/rateLimit.ts';
import {
  findInternalOperatorIdentity,
  normalizeOperatorEmail,
  resolveOperatorIdentityMatches,
  type OperatorIdentityLookupResult,
} from '../db/repositories/operatorRepo.ts';
import type { InternalOperatorRow } from '../db/schema.ts';
import type { OperatorIdentity } from '../shared/contracts.ts';

export interface OperatorAuthRequest extends Request {
  operator?: OperatorIdentity;
  firebaseUid?: string;
}

function getAllowlistedOperatorEmails(env: NodeJS.ProcessEnv = process.env): Set<string> {
  const raw = env.INTERNAL_OPERATOR_EMAILS ?? '';
  const emails = raw
    .split(',')
    .map((item) => normalizeOperatorEmail(item))
    .filter(Boolean);
  return new Set(emails);
}

export interface OperatorAuthMiddlewareDeps {
  verifyBearerToken?: (authHeader: string | undefined) => Promise<DecodedIdToken | null>;
  findInternalOperatorIdentity?: (
    firebaseUid: string,
    email: string,
  ) => Promise<OperatorIdentityLookupResult>;
  findActiveInternalOperator?: (
    firebaseUid: string,
    email: string,
  ) => Promise<InternalOperatorRow | null>;
  getEnv?: () => NodeJS.ProcessEnv;
  rateLimiters?: OpsRateLimiters;
}

/**
 * Strictly isolated authorization boundary for internal RaaS operations.
 * Customer session cookies are never accepted here; a valid Firebase ID token
 * with revocation checking and verified email belonging to an active internal
 * operator is mandatory.
 */
export function createRequireInternalOperator(deps: OperatorAuthMiddlewareDeps = {}) {
  const getEnv = deps.getEnv ?? (() => process.env);
  const verifyBearer =
    deps.verifyBearerToken ??
    ((authHeader: string | undefined) => verifyBearerFirebaseToken(authHeader, undefined, getEnv()));
  const lookupOperatorIdentity =
    deps.findInternalOperatorIdentity ??
    (deps.findActiveInternalOperator
      ? async (firebaseUid: string, email: string): Promise<OperatorIdentityLookupResult> => {
          const row = await deps.findActiveInternalOperator!(firebaseUid, email);
          return row ? resolveOperatorIdentityMatches([row], firebaseUid, email) : { status: 'not_found' };
        }
      : findInternalOperatorIdentity);
  const rateLimiters = deps.rateLimiters;

  return async function requireInternalOperator(
    req: OperatorAuthRequest,
    res: Response,
    next: NextFunction,
  ) {
    const clientIp = getClientIpFromRequest(req);
    try {
      if (rateLimiters) {
        const failPeek = rateLimiters.opsFailIp.peek(clientIp);
        if (!failPeek.allowed) {
          return sendRateLimitExceeded(res, failPeek, 'ops');
        }
        const ipRes = rateLimiters.opsIp.consume(clientIp);
        if (!ipRes.allowed) {
          return sendRateLimitExceeded(res, ipRes, 'ops');
        }
      }

      const decoded = await verifyBearer(req.headers.authorization);
      if (!hasVerifiedEmailClaim(decoded)) {
        rateLimiters?.opsFailIp.consume(clientIp);
        return res.status(401).json({
          error: 'Unauthorized: Operator authentication required',
          code: 'OPS_UNAUTHENTICATED',
        });
      }

      if (rateLimiters) {
        const preDbRes = rateLimiters.opsPreDbUid.consume(decoded.uid);
        if (!preDbRes.allowed) {
          return sendRateLimitExceeded(res, preDbRes, 'ops');
        }
      }

      let lookupResult: OperatorIdentityLookupResult;
      try {
        lookupResult = await lookupOperatorIdentity(decoded.uid, decoded.email);
      } catch {
        return res.status(503).json({
          error: 'Authentication verification service unavailable',
          code: 'OPS_AUTH_UNAVAILABLE',
        });
      }

      if (lookupResult.status === 'inactive' || lookupResult.status === 'conflict') {
        return res.status(403).json({
          error: 'Forbidden: Internal operator permissions required',
          code: 'OPS_FORBIDDEN',
        });
      }

      if (lookupResult.status === 'active') {
        const dbOperator = lookupResult.operator;
        req.firebaseUid = decoded.uid;
        req.operator = {
          id: dbOperator.id,
          email: normalizeOperatorEmail(dbOperator.email),
          role: dbOperator.role === 'admin' ? 'admin' : 'operator',
        };
      } else {
        const normalizedEmail = normalizeOperatorEmail(decoded.email);
        const allowlist = getAllowlistedOperatorEmails(getEnv());
        if (!allowlist.has(normalizedEmail)) {
          return res.status(403).json({
            error: 'Forbidden: Internal operator permissions required',
            code: 'OPS_FORBIDDEN',
          });
        }
        req.firebaseUid = decoded.uid;
        req.operator = {
          id: 0,
          email: normalizedEmail,
          role: 'operator',
        };
      }

      if (rateLimiters) {
        const operatorKey =
          req.operator.id > 0
            ? `id:${req.operator.id}`
            : req.firebaseUid
              ? `uid:${req.firebaseUid}`
              : `email:${req.operator.email}`;
        const opRes = rateLimiters.opsOperator.consume(operatorKey);
        if (!opRes.allowed) {
          return sendRateLimitExceeded(res, opRes, 'ops');
        }
      }

      return next();
    } catch (error) {
      if (error instanceof FirebaseAuthVerificationError) {
        if (error.statusCode !== 503) {
          rateLimiters?.opsFailIp.consume(clientIp);
        }
        return res.status(error.statusCode).json({
          error:
            error.statusCode === 503
              ? 'Authentication verification service unavailable'
              : 'Unauthorized: Invalid operator credentials',
          code:
            error.statusCode === 503 ? 'OPS_AUTH_UNAVAILABLE' : 'OPS_AUTH_ERROR',
        });
      }

      console.warn('Internal operator verification error');
      return res.status(401).json({
        error: 'Unauthorized: Invalid operator credentials',
        code: 'OPS_AUTH_ERROR',
      });
    }
  };
}

export const requireInternalOperator = createRequireInternalOperator({
  rateLimiters: createOpsRateLimiters(),
});
