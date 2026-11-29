import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { isStrongSessionSecret, validateAppUrl } from '../config/env.ts';

export const CUSTOMER_SESSION_COOKIE = 'raas_customer_session';
export const CSRF_HEADER_NAME = 'x-csrf-token';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

const devEphemeralSecret = crypto.randomBytes(32);

export function getSessionSecret(env: NodeJS.ProcessEnv = process.env): Buffer {
  const isProduction = env.NODE_ENV === 'production';
  const configured = env.SESSION_SECRET?.trim() ?? '';

  if (configured) {
    const check = isStrongSessionSecret(configured);
    if (!check.valid) {
      throw new Error(check.reason || 'Invalid SESSION_SECRET configuration.');
    }
    return crypto.createHash('sha256').update(configured, 'utf8').digest();
  }

  if (isProduction) {
    throw new Error('SESSION_SECRET must be set in production.');
  }

  return devEphemeralSecret;
}

export interface SignedSessionPayload {
  uid: string;
  cid: number;
  sid: string;
  iat: number;
  exp: number;
}

export function signCustomerSession(
  uid: string,
  customerId: number,
  env: NodeJS.ProcessEnv = process.env,
): { token: string; payload: SignedSessionPayload } {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload: SignedSessionPayload = {
    uid,
    cid: customerId,
    sid: crypto.randomBytes(32).toString('base64url'),
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SECONDS,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', getSessionSecret(env))
    .update(encodedPayload)
    .digest('base64url');

  return {
    token: `${encodedPayload}.${signature}`,
    payload,
  };
}

export function hashSessionId(sid: string): string {
  if (!sid || typeof sid !== 'string') {
    throw new Error('Session ID must be a non-empty string.');
  }
  return crypto.createHash('sha256').update(sid, 'utf8').digest('hex');
}

export function verifyCustomerSession(
  token: string,
  env: NodeJS.ProcessEnv = process.env,
): SignedSessionPayload | null {
  if (!token || !token.includes('.')) {
    return null;
  }

  const parts = token.split('.');
  if (parts.length !== 2) {
    return null;
  }

  const [encodedPayload, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret(env))
    .update(encodedPayload)
    .digest('base64url');

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8'),
    ) as SignedSessionPayload;

    const nowSec = Math.floor(Date.now() / 1000);
    if (
      typeof parsed.uid !== 'string' ||
      !parsed.uid ||
      typeof parsed.cid !== 'number' ||
      typeof parsed.sid !== 'string' ||
      parsed.sid.length < 16 ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= nowSec
    ) {
      return null;
    }

    return parsed;
  } catch {
    return null;
  }
}

export function createCsrfToken(
  sessionPayload: Pick<SignedSessionPayload, 'uid' | 'cid' | 'sid'>,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return crypto
    .createHmac('sha256', getSessionSecret(env))
    .update(`csrf:${sessionPayload.uid}:${sessionPayload.cid}:${sessionPayload.sid}`)
    .digest('base64url');
}

export function verifyCsrfToken(
  sessionPayload: Pick<SignedSessionPayload, 'uid' | 'cid' | 'sid'>,
  providedTokenHeader: string | string[] | undefined,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (typeof providedTokenHeader !== 'string') {
    return false;
  }
  const provided = providedTokenHeader.trim();
  if (!provided) {
    return false;
  }

  const expected = createCsrfToken(sessionPayload, env);
  const providedBuf = Buffer.from(provided, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');

  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  if (!cookieHeader) {
    return {};
  }

  const cookies: Record<string, string> = {};
  for (const part of cookieHeader.split(';')) {
    const eqIndex = part.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const val = part.slice(eqIndex + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

export function setCustomerSessionCookie(res: Response, sessionToken: string): void {
  res.cookie(CUSTOMER_SESSION_COOKIE, sessionToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
    maxAge: SESSION_TTL_SECONDS * 1000,
  });
}

export function clearCustomerSessionCookie(res: Response): void {
  res.clearCookie(CUSTOMER_SESSION_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
  });
}

function getAllowedOrigins(env: NodeJS.ProcessEnv): Set<string> {
  const isProduction = env.NODE_ENV === 'production';
  const { trustedOrigin } = validateAppUrl(env.APP_URL, isProduction);
  const allowed = new Set<string>();

  if (trustedOrigin) {
    allowed.add(trustedOrigin);
  }

  if (!isProduction) {
    const port = Number(env.PORT) || 3000;
    allowed.add(`http://localhost:${port}`);
    allowed.add(`http://127.0.0.1:${port}`);
  }

  return allowed;
}

function extractRequestOrigin(headerValue: string | undefined): string | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (!trimmed || trimmed === 'null') {
    return null;
  }
  try {
    return new URL(trimmed).origin;
  } catch {
    return null;
  }
}

/**
 * Strictly validates Origin (or Referer as fallback when Origin is absent)
 * against the server-configured trusted origin(s).
 * Never trusts X-Forwarded-Host, X-Requested-With, or Authorization header presence.
 */
export function verifyTrustedOrigin(
  req: Request,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  let allowedOrigins: Set<string>;
  try {
    allowedOrigins = getAllowedOrigins(env);
  } catch {
    return false;
  }

  if (allowedOrigins.size === 0) {
    return false;
  }

  const rawOrigin = req.headers.origin;
  if (rawOrigin !== undefined) {
    const parsedOrigin = extractRequestOrigin(
      Array.isArray(rawOrigin) ? rawOrigin[0] : rawOrigin,
    );
    return parsedOrigin !== null && allowedOrigins.has(parsedOrigin);
  }

  const rawReferer = req.headers.referer;
  if (rawReferer !== undefined) {
    const parsedRefererOrigin = extractRequestOrigin(
      Array.isArray(rawReferer) ? rawReferer[0] : rawReferer,
    );
    return parsedRefererOrigin !== null && allowedOrigins.has(parsedRefererOrigin);
  }

  return false;
}
