import {
  getRedirectResult,
  onAuthStateChanged,
  signInWithPopup,
  signInWithRedirect,
  signOut,
  type User,
} from 'firebase/auth';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { auth, googleAuthProvider } from '../../lib/firebase.ts';
import {
  FICTIONAL_TEST_BUSINESS_PRESET,
  type CreateProfileRequestInput,
  type CustomerProfile,
  type CustomerSessionResponse,
  type ProfileRequestSummary,
  type TestModeStatus,
} from '../../shared/contracts.ts';

export interface TestApiTrace {
  method: string;
  endpoint: string;
  httpStatus: number;
  ok: boolean;
  body: unknown;
  timestamp: string;
}

interface AuthContextValue {
  customer: CustomerProfile | null;
  activeRequest: ProfileRequestSummary | null;
  isNewCustomer: boolean;
  isInitializing: boolean;
  isSigningIn: boolean;
  error: string | null;
  testMode: TestModeStatus;
  lastTestTrace: TestApiTrace | null;
  clearError: () => void;
  signInWithGoogle: () => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  submitBusinessRequest: (input: CreateProfileRequestInput) => Promise<ProfileRequestSummary>;
  testRetrieveActiveRequest: () => Promise<TestApiTrace>;
  testRetrieveRequestById: (requestId: number) => Promise<TestApiTrace>;
  testDuplicateSubmission: () => Promise<TestApiTrace>;
  testCancelRequest: (requestId: number) => Promise<TestApiTrace>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const POPUP_FALLBACK_CODES = new Set([
  'auth/popup-blocked',
  'auth/operation-not-supported-in-this-environment',
]);

function mapFirebaseAuthError(error: unknown): string {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code)
      : '';

  switch (code) {
    case 'auth/popup-closed-by-user':
    case 'auth/cancelled-popup-request':
      return 'تم إلغاء تسجيل الدخول قبل إكماله. يمكنك المحاولة مرة أخرى.';
    case 'auth/network-request-failed':
      return 'تعذر الاتصال بالشبكة. تحقق من اتصال الإنترنت وحاول مرة أخرى.';
    case 'auth/too-many-requests':
      return 'تم إجراء محاولات متكررة. يرجى الانتظار قليلاً ثم إعادة المحاولة.';
    case 'auth/user-disabled':
      return 'هذا الحساب معطّل حالياً. يرجى التواصل مع الدعم.';
    default:
      if (error instanceof Error && error.message) {
        return error.message;
      }
      return 'حدث خطأ غير متوقع أثناء تسجيل الدخول باستخدام Google.';
  }
}

export const PREVIEW_SESSION_REFRESH_MESSAGE =
  'تعذر إكمال الطلب لأن جلسة المعاينة المصادق عليها تحتاج إلى تحديث. يرجى تحديث الصفحة أو إعادة فتح المعاينة والمحاولة مرة أخرى.';

const INVALID_JSON_RESPONSE_MESSAGE =
  'استجاب الخادم ببيانات غير صالحة. يرجى تحديث الصفحة والمحاولة مرة أخرى.';

export class ApiResponseError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fieldErrors?: Record<string, string>;

  constructor(
    message: string,
    status: number,
    code = 'API_ERROR',
    fieldErrors?: Record<string, string>,
  ) {
    super(message);
    this.name = 'ApiResponseError';
    this.status = status;
    this.code = code;
    this.fieldErrors = fieldErrors;
  }
}

export function isJsonContentType(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  const mediaType = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  return mediaType === 'application/json' || mediaType.endsWith('+json');
}

function isHtmlContentType(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  const mediaType = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  return mediaType === 'text/html' || mediaType === 'application/xhtml+xml';
}

function looksLikeHtmlBody(rawBody: string): boolean {
  const trimmed = rawBody.trimStart().toLowerCase();
  return (
    trimmed.startsWith('<!doctype') ||
    trimmed.startsWith('<html') ||
    trimmed.startsWith('<head') ||
    trimmed.startsWith('<body')
  );
}

export async function parseSafeApiJsonResponse<T>(
  response: Response,
  fallbackErrorMessage: string,
): Promise<T> {
  if (
    response.type === 'opaqueredirect' ||
    response.redirected ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw new ApiResponseError(
      PREVIEW_SESSION_REFRESH_MESSAGE,
      response.status,
      'PREVIEW_SESSION_REDIRECT',
    );
  }

  const contentType = response.headers.get('content-type');
  if (!isJsonContentType(contentType)) {
    const rawBody = await response.text().catch(() => '');
    if (isHtmlContentType(contentType) || looksLikeHtmlBody(rawBody)) {
      throw new ApiResponseError(
        PREVIEW_SESSION_REFRESH_MESSAGE,
        response.status,
        'HTML_RESPONSE_RECEIVED',
      );
    }

    throw new ApiResponseError(
      fallbackErrorMessage,
      response.status,
      'NON_JSON_RESPONSE',
    );
  }

  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new ApiResponseError(
      INVALID_JSON_RESPONSE_MESSAGE,
      response.status,
      'INVALID_JSON_RESPONSE',
    );
  }

  if (!data || typeof data !== 'object') {
    throw new ApiResponseError(
      INVALID_JSON_RESPONSE_MESSAGE,
      response.status,
      'INVALID_JSON_RESPONSE',
    );
  }

  if (!response.ok) {
    const payload = data as {
      error?: unknown;
      code?: unknown;
      fieldErrors?: unknown;
    };
    const message =
      typeof payload.error === 'string' && payload.error.trim().length > 0
        ? payload.error
        : fallbackErrorMessage;
    const code =
      typeof payload.code === 'string' && payload.code.trim().length > 0
        ? payload.code
        : 'API_ERROR';
    let fieldErrors: Record<string, string> | undefined;
    if (
      payload.fieldErrors &&
      typeof payload.fieldErrors === 'object' &&
      !Array.isArray(payload.fieldErrors)
    ) {
      const cleaned: Record<string, string> = {};
      for (const [k, v] of Object.entries(payload.fieldErrors)) {
        if (typeof v === 'string' && v.trim().length > 0) {
          cleaned[k] = v;
        }
      }
      if (Object.keys(cleaned).length > 0) {
        fieldErrors = cleaned;
      }
    }
    throw new ApiResponseError(message, response.status, code, fieldErrors);
  }

  return data as T;
}

export const LOGOUT_NETWORK_ERROR_MESSAGE =
  'تعذر الاتصال بالخادم لإنهاء الجلسة. لم يتم تسجيل خروجك، يرجى المحاولة مرة أخرى.';

export const LOGOUT_UNCONFIRMED_MESSAGE =
  'تعذر تأكيد إنهاء الجلسة على الخادم. لم يتم تسجيل خروجك، يرجى المحاولة مرة أخرى.';

export const EXPECTED_FIREBASE_UID_HEADER = 'X-Expected-Firebase-Uid';
export const BROWSER_AUTH_LOCK_NAME = 'raas_customer_auth_lock';
export const STALE_SESSION_SYNC_CODE = 'STALE_SESSION_SYNC';

export const BROWSER_LOCK_UNAVAILABLE_MESSAGE =
  'تعذر تأمين مزامنة الجلسة في المتصفح. يرجى تحديث الصفحة أو استخدام متصفح يدعم تأمين الجلسات.';

export const ACCOUNT_IDENTITY_MISMATCH_MESSAGE =
  'تعذر التحقق من تطابق جلسة الحساب الحالية. يرجى إعادة تسجيل الدخول والمحاولة مرة أخرى.';

export type SessionSyncMode = 'restore' | 'create';

export interface SessionSyncFirebaseUser {
  uid: string;
  email: string | null;
  emailVerified: boolean;
  getIdToken: () => Promise<string>;
}

export interface BrowserAuthLockLike {
  request: <T>(
    name: string,
    options: { mode: 'exclusive' },
    callback: () => Promise<T>,
  ) => Promise<T>;
}

export interface WithBrowserAuthLockOptions {
  locks?: BrowserAuthLockLike | null;
  hasWindow?: boolean;
  lockName?: string;
}

export async function withBrowserAuthLock<T>(
  task: () => Promise<T>,
  options: WithBrowserAuthLockOptions = {},
): Promise<T> {
  const hasWindow = options.hasWindow ?? (typeof window !== 'undefined');
  const lockName = options.lockName ?? BROWSER_AUTH_LOCK_NAME;
  const locks =
    options.locks !== undefined
      ? options.locks
      : typeof navigator !== 'undefined' && navigator.locks
        ? (navigator.locks as unknown as BrowserAuthLockLike)
        : null;

  if (!locks || typeof locks.request !== 'function') {
    if (hasWindow) {
      throw new ApiResponseError(
        BROWSER_LOCK_UNAVAILABLE_MESSAGE,
        428,
        'BROWSER_LOCK_UNAVAILABLE',
      );
    }
    return task();
  }

  let taskEntered = false;
  try {
    return await locks.request(lockName, { mode: 'exclusive' }, async () => {
      taskEntered = true;
      return await task();
    });
  } catch (err) {
    if (taskEntered) {
      throw err;
    }
    throw new ApiResponseError(
      BROWSER_LOCK_UNAVAILABLE_MESSAGE,
      428,
      'BROWSER_LOCK_UNAVAILABLE',
    );
  }
}

export function isStaleSessionSyncError(err: unknown): boolean {
  return err instanceof ApiResponseError && err.code === STALE_SESSION_SYNC_CODE;
}

function makeStaleSessionSyncError(): ApiResponseError {
  return new ApiResponseError(
    'تم تجاوز طلب مزامنة الجلسة بطلب أحدث.',
    409,
    STALE_SESSION_SYNC_CODE,
  );
}

export interface PerformServerVerifiedLogoutOptions {
  getCsrfToken: () => string | null;
  setCsrfToken: (token: string | null) => void;
  fetchImpl?: typeof fetch;
  apiBaseUrl?: string;
}

export interface ServerVerifiedLogoutResult {
  ok: true;
  alreadyInactive: boolean;
}

type CookieCsrfLookupResult =
  | { status: 'csrf'; csrfToken: string }
  | { status: 'already_unauthenticated' };

async function lookupCookieCsrfForLogout(
  fetchImpl: typeof fetch,
  apiBaseUrl: string,
  setCsrfToken: (token: string | null) => void,
): Promise<CookieCsrfLookupResult> {
  const meResponse = await fetchImpl(`${apiBaseUrl}/api/auth/me`, {
    method: 'GET',
    credentials: 'include',
    redirect: 'manual',
  });

  try {
    const meData = await parseSafeApiJsonResponse<CustomerSessionResponse>(
      meResponse,
      'تعذر التحقق من الجلسة الحالية قبل تسجيل الخروج.',
    );
    const recoveredToken =
      typeof meData.csrfToken === 'string' && meData.csrfToken.trim().length > 0
        ? meData.csrfToken
        : null;
    if (!recoveredToken) {
      throw new ApiResponseError(
        'تعذر التحقق من رمز الحماية للجلسة.',
        403,
        'CSRF_TOKEN_INVALID',
      );
    }
    setCsrfToken(recoveredToken);
    return { status: 'csrf', csrfToken: recoveredToken };
  } catch (err) {
    if (err instanceof ApiResponseError && err.status === 401) {
      return { status: 'already_unauthenticated' };
    }
    throw err;
  }
}

export async function performServerVerifiedLogout(
  options: PerformServerVerifiedLogoutOptions,
): Promise<ServerVerifiedLogoutResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const apiBaseUrl = options.apiBaseUrl ?? '';

  let csrfToken = options.getCsrfToken();
  if (!csrfToken) {
    const lookup = await lookupCookieCsrfForLogout(
      fetchImpl,
      apiBaseUrl,
      options.setCsrfToken,
    );
    if (lookup.status === 'already_unauthenticated') {
      return { ok: true, alreadyInactive: true };
    }
    csrfToken = lookup.csrfToken;
  }

  const postLogout = async (token: string) => {
    const response = await fetchImpl(`${apiBaseUrl}/api/auth/logout`, {
      method: 'POST',
      credentials: 'include',
      redirect: 'manual',
      headers: {
        'X-CSRF-Token': token,
      },
    });

    const data = await parseSafeApiJsonResponse<{ ok?: unknown }>(
      response,
      LOGOUT_UNCONFIRMED_MESSAGE,
    );
    if (data.ok !== true) {
      throw new ApiResponseError(
        LOGOUT_UNCONFIRMED_MESSAGE,
        response.status,
        'LOGOUT_UNCONFIRMED',
      );
    }
  };

  try {
    await postLogout(csrfToken);
    return { ok: true, alreadyInactive: false };
  } catch (err) {
    if (err instanceof ApiResponseError && err.status === 401) {
      return { ok: true, alreadyInactive: true };
    }

    if (
      err instanceof ApiResponseError &&
      err.status === 403 &&
      err.code === 'CSRF_TOKEN_INVALID'
    ) {
      const lookup = await lookupCookieCsrfForLogout(
        fetchImpl,
        apiBaseUrl,
        options.setCsrfToken,
      );
      if (lookup.status === 'already_unauthenticated') {
        return { ok: true, alreadyInactive: true };
      }
      await postLogout(lookup.csrfToken);
      return { ok: true, alreadyInactive: false };
    }

    throw err;
  }
}

export interface SessionSnapshotInput {
  authenticatedUid: string | null;
  csrfToken: string | null;
  idToken?: string | null;
  customer: CustomerProfile | null;
  activeRequest: ProfileRequestSummary | null;
  isNewCustomer: boolean;
}

export interface CustomerAuthCoordinatorDeps {
  getCurrentFirebaseUser: () => SessionSyncFirebaseUser | null;
  getAuthenticatedFirebaseUid: () => string | null;
  setAuthenticatedFirebaseUid: (uid: string | null) => void;
  getCsrfToken: () => string | null;
  setCsrfToken: (token: string | null) => void;
  setIdToken: (token: string | null) => void;
  applySessionSnapshot: (snapshot: SessionSnapshotInput) => void;
  clearSessionState: (options?: { clearTestTrace?: boolean }) => void;
  setError: (message: string | null) => void;
  signOutFirebase: () => Promise<void>;
  fetchImpl?: typeof fetch;
  apiBaseUrl?: string;
  acquireBrowserAuthLock?: <T>(task: () => Promise<T>) => Promise<T>;
  mapError?: (error: unknown) => string;
}

type InFlightOperationMode = SessionSyncMode | 'logout';

interface InFlightSyncEntry {
  uid: string | null;
  mode: InFlightOperationMode;
  generation: number;
  promise: Promise<void>;
}

export function createCustomerAuthCoordinator(deps: CustomerAuthCoordinatorDeps) {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const apiBaseUrl = deps.apiBaseUrl ?? '';
  const acquireLock =
    deps.acquireBrowserAuthLock ?? (<T,>(task: () => Promise<T>) => withBrowserAuthLock(task));
  const mapError = deps.mapError ?? mapFirebaseAuthError;

  let syncGeneration = 0;
  let inFlightSync: InFlightSyncEntry | null = null;
  let isDisposed = false;
  let hasCookieRestoredState = false;

  function getCurrentUid(): string | null {
    return deps.getCurrentFirebaseUser()?.uid ?? null;
  }

  function clearCoordinatorSessionState(options?: { clearTestTrace?: boolean }): void {
    hasCookieRestoredState = false;
    deps.clearSessionState(options);
  }

  function quarantineCrossAccountState(nextUid: string | null): void {
    const prevUid = deps.getAuthenticatedFirebaseUid();
    if (
      (prevUid !== null && prevUid !== nextUid) ||
      (prevUid === null && (hasCookieRestoredState || deps.getCsrfToken() !== null))
    ) {
      clearCoordinatorSessionState({ clearTestTrace: true });
    }
  }

  async function syncSessionForFirebaseUser(
    firebaseUser: SessionSyncFirebaseUser,
    mode: SessionSyncMode,
  ): Promise<void> {
    quarantineCrossAccountState(firebaseUser.uid);

    const existing = inFlightSync;
    if (existing && existing.mode !== 'logout' && existing.uid === firebaseUser.uid) {
      if (mode === 'restore' || existing.mode === 'create') {
        return existing.promise;
      }
    }

    const myGeneration = ++syncGeneration;
    const expectedUid = firebaseUser.uid;
    const priorSync = inFlightSync;

    const isActiveContext = () =>
      !isDisposed && syncGeneration === myGeneration && getCurrentUid() === expectedUid;

    const assertActiveContext = () => {
      if (!isActiveContext()) {
        throw makeStaleSessionSyncError();
      }
    };

    const run = async (): Promise<void> => {
      let sawGet401 = false;
      try {
        if (priorSync) {
          await priorSync.promise.catch(() => undefined);
        }
        assertActiveContext();

        await acquireLock(async () => {
          assertActiveContext();

          if (mode === 'restore') {
            const meResponse = await fetchImpl(`${apiBaseUrl}/api/auth/me`, {
              method: 'GET',
              credentials: 'include',
              redirect: 'manual',
              headers: {
                [EXPECTED_FIREBASE_UID_HEADER]: expectedUid,
              },
            });

            let meData: CustomerSessionResponse | null = null;
            let shouldFallbackToPost = false;

            try {
              meData = await parseSafeApiJsonResponse<CustomerSessionResponse>(
                meResponse,
                'تعذر التحقق من الجلسة الحالية على الخادم.',
              );
            } catch (err) {
              assertActiveContext();
              if (err instanceof ApiResponseError && err.status === 401) {
                sawGet401 = true;
                shouldFallbackToPost = true;
              } else {
                throw err;
              }
            }

            if (meData && !shouldFallbackToPost) {
              assertActiveContext();
              if (!firebaseUser.emailVerified) {
                throw new ApiResponseError(
                  'يلزم تأكيد البريد الإلكتروني لحساب Google قبل المتابعة.',
                  401,
                  'EMAIL_NOT_VERIFIED',
                );
              }
              const meCsrf =
                typeof meData.csrfToken === 'string' && meData.csrfToken.trim().length > 0
                  ? meData.csrfToken
                  : null;
              const expectedEmail = firebaseUser.email?.trim().toLowerCase() ?? '';
              const actualEmail = meData.customer.email.trim().toLowerCase();

              if (meCsrf && expectedEmail.length > 0 && actualEmail === expectedEmail) {
                hasCookieRestoredState = false;
                deps.applySessionSnapshot({
                  authenticatedUid: expectedUid,
                  csrfToken: meCsrf,
                  customer: meData.customer,
                  activeRequest: meData.activeRequest,
                  isNewCustomer: false,
                });
                deps.setError(null);
                return;
              }
            }
          }

          assertActiveContext();
          if (!firebaseUser.emailVerified) {
            throw new ApiResponseError(
              'يلزم تأكيد البريد الإلكتروني لحساب Google قبل المتابعة.',
              401,
              'EMAIL_NOT_VERIFIED',
            );
          }

          const idToken = await firebaseUser.getIdToken();
          assertActiveContext();
          deps.setIdToken(idToken);

          const postResponse = await fetchImpl(`${apiBaseUrl}/api/auth/session`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${idToken}`,
              'Content-Type': 'application/json',
            },
            credentials: 'include',
            redirect: 'manual',
          });

          const postData = await parseSafeApiJsonResponse<CustomerSessionResponse>(
            postResponse,
            'تعذر توثيق الجلسة على الخادم.',
          );
          assertActiveContext();

          const postCsrf =
            typeof postData.csrfToken === 'string' && postData.csrfToken.trim().length > 0
              ? postData.csrfToken
              : null;
          if (!postCsrf) {
            throw new ApiResponseError(
              INVALID_JSON_RESPONSE_MESSAGE,
              502,
              'INVALID_SESSION_RESPONSE',
            );
          }

          hasCookieRestoredState = false;
          deps.applySessionSnapshot({
            authenticatedUid: expectedUid,
            csrfToken: postCsrf,
            idToken,
            customer: postData.customer,
            activeRequest: postData.activeRequest,
            isNewCustomer: postData.isNewCustomer,
          });
          deps.setError(null);
        });
      } catch (err) {
        if (isStaleSessionSyncError(err) || !isActiveContext()) {
          throw makeStaleSessionSyncError();
        }

        const isFinalAuthRejection = err instanceof ApiResponseError && err.status === 401;
        if (isFinalAuthRejection) {
          clearCoordinatorSessionState({ clearTestTrace: false });
        } else {
          const canPreserveSameIdentity =
            deps.getAuthenticatedFirebaseUid() === expectedUid && !sawGet401;
          if (!canPreserveSameIdentity) {
            clearCoordinatorSessionState({ clearTestTrace: false });
          }
        }

        deps.setError(mapError(err));
        throw err;
      } finally {
        if (inFlightSync?.generation === myGeneration) {
          inFlightSync = null;
        }
      }
    };

    const runPromise = run();
    inFlightSync = {
      uid: expectedUid,
      mode,
      generation: myGeneration,
      promise: runPromise,
    };
    return runPromise;
  }

  async function restoreSessionFromCookie(): Promise<void> {
    const existing = inFlightSync;
    if (existing && existing.mode !== 'logout' && existing.uid === null) {
      return existing.promise;
    }

    const myGeneration = ++syncGeneration;
    const priorSync = inFlightSync;

    const isActiveAnonymousContext = () =>
      !isDisposed && syncGeneration === myGeneration && getCurrentUid() === null;

    const assertActiveAnonymousContext = () => {
      if (!isActiveAnonymousContext()) {
        throw makeStaleSessionSyncError();
      }
    };

    const run = async (): Promise<void> => {
      try {
        if (priorSync) {
          await priorSync.promise.catch(() => undefined);
        }
        assertActiveAnonymousContext();

        // Firebase user is absent; never retain a confirmed UID or Bearer token.
        deps.setAuthenticatedFirebaseUid(null);
        deps.setIdToken(null);

        await acquireLock(async () => {
          assertActiveAnonymousContext();

          const response = await fetchImpl(`${apiBaseUrl}/api/auth/me`, {
            method: 'GET',
            credentials: 'include',
            redirect: 'manual',
          });

          const data = await parseSafeApiJsonResponse<CustomerSessionResponse>(
            response,
            'تعذر التحقق من الجلسة الحالية على الخادم.',
          );
          assertActiveAnonymousContext();

          const recoveredCsrf =
            typeof data.csrfToken === 'string' && data.csrfToken.trim().length > 0
              ? data.csrfToken
              : null;

          hasCookieRestoredState = true;
          deps.applySessionSnapshot({
            authenticatedUid: null,
            csrfToken: recoveredCsrf,
            customer: data.customer,
            activeRequest: data.activeRequest,
            isNewCustomer: false,
          });
        });
      } catch (err) {
        if (isStaleSessionSyncError(err) || !isActiveAnonymousContext()) {
          return;
        }

        clearCoordinatorSessionState({ clearTestTrace: false });
        if (
          err instanceof ApiResponseError &&
          (err.code === 'PREVIEW_SESSION_REDIRECT' ||
            err.code === 'HTML_RESPONSE_RECEIVED' ||
            err.code === 'BROWSER_LOCK_UNAVAILABLE')
        ) {
          deps.setError(err.message);
        }
      } finally {
        if (inFlightSync?.generation === myGeneration) {
          inFlightSync = null;
        }
      }
    };

    const runPromise = run();
    inFlightSync = {
      uid: null,
      mode: 'restore',
      generation: myGeneration,
      promise: runPromise,
    };
    return runPromise;
  }

  async function refreshSession(): Promise<void> {
    const currentUser = deps.getCurrentFirebaseUser();
    if (currentUser) {
      await syncSessionForFirebaseUser(currentUser, 'restore');
      return;
    }
    await restoreSessionFromCookie();
  }

  async function logout(): Promise<void> {
    deps.setError(null);
    const priorSync = inFlightSync;
    const myGeneration = ++syncGeneration;
    const expectedLogoutUid = getCurrentUid();

    const isActiveLogoutContext = () =>
      !isDisposed &&
      syncGeneration === myGeneration &&
      getCurrentUid() === expectedLogoutUid;

    const run = async (): Promise<void> => {
      try {
        if (priorSync) {
          await priorSync.promise.catch(() => undefined);
        }

        if (!isActiveLogoutContext()) {
          return;
        }

        try {
          await acquireLock(() =>
            performServerVerifiedLogout({
              getCsrfToken: deps.getCsrfToken,
              setCsrfToken: deps.setCsrfToken,
              fetchImpl,
              apiBaseUrl,
            }),
          );
        } catch (err) {
          const message =
            err instanceof ApiResponseError
              ? err.message
              : LOGOUT_NETWORK_ERROR_MESSAGE;
          if (isActiveLogoutContext()) {
            deps.setError(message);
          }
          return;
        }

        if (!isDisposed) {
          clearCoordinatorSessionState({ clearTestTrace: true });
        }
        if (isActiveLogoutContext()) {
          await deps.signOutFirebase().catch(() => undefined);
        }
      } finally {
        if (inFlightSync?.generation === myGeneration) {
          inFlightSync = null;
        }
      }
    };

    const runPromise = run();
    inFlightSync = {
      uid: expectedLogoutUid,
      mode: 'logout',
      generation: myGeneration,
      promise: runPromise,
    };
    return runPromise;
  }

  async function buildAuthenticatedHeaders(
    includeContentType: boolean,
    includeTestModeHeader: boolean,
    isTestModeEnabled: boolean,
  ): Promise<Record<string, string>> {
    while (inFlightSync) {
      await inFlightSync.promise;
    }

    const confirmedUid = deps.getAuthenticatedFirebaseUid();
    const currentFirebaseUid = getCurrentUid();
    if (confirmedUid === null || currentFirebaseUid !== confirmedUid) {
      throw new ApiResponseError(
        ACCOUNT_IDENTITY_MISMATCH_MESSAGE,
        409,
        'ACCOUNT_IDENTITY_MISMATCH',
      );
    }

    const csrfToken = deps.getCsrfToken();
    if (!csrfToken) {
      throw new ApiResponseError(
        ACCOUNT_IDENTITY_MISMATCH_MESSAGE,
        409,
        'ACCOUNT_IDENTITY_MISMATCH',
      );
    }

    const headers: Record<string, string> = {
      'X-CSRF-Token': csrfToken,
    };
    if (includeContentType) {
      headers['Content-Type'] = 'application/json';
    }
    if (includeTestModeHeader && isTestModeEnabled) {
      headers['X-RaaS-Test-Mode'] = 'true';
    }

    return headers;
  }

  function dispose(): void {
    isDisposed = true;
  }

  return {
    syncSessionForFirebaseUser,
    restoreSessionFromCookie,
    refreshSession,
    logout,
    buildAuthenticatedHeaders,
    dispose,
    getCurrentGeneration: () => syncGeneration,
  };
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [customer, setCustomer] = useState<CustomerProfile | null>(null);
  const [activeRequest, setActiveRequest] = useState<ProfileRequestSummary | null>(null);
  const [isNewCustomer, setIsNewCustomer] = useState(false);
  const [isInitializing, setIsInitializing] = useState(true);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testMode, setTestMode] = useState<TestModeStatus>({
    enabled: false,
    databaseName: null,
    bannerText: null,
  });
  const [lastTestTrace, setLastTestTrace] = useState<TestApiTrace | null>(null);

  // Keep Firebase ID token, CSRF token, and confirmed session UID strictly in React memory.
  const idTokenRef = useRef<string | null>(null);
  const csrfTokenRef = useRef<string | null>(null);
  const authenticatedFirebaseUidRef = useRef<string | null>(null);
  const interactiveSignInActiveRef = useRef(false);
  const handledRedirectUidRef = useRef<string | null>(null);
  const handledPopupUidRef = useRef<string | null>(null);
  const coordinatorRef = useRef<ReturnType<typeof createCustomerAuthCoordinator> | null>(null);

  if (!coordinatorRef.current) {
    coordinatorRef.current = createCustomerAuthCoordinator({
      getCurrentFirebaseUser: () => auth.currentUser,
      getAuthenticatedFirebaseUid: () => authenticatedFirebaseUidRef.current,
      setAuthenticatedFirebaseUid: (uid) => {
        authenticatedFirebaseUidRef.current = uid;
      },
      getCsrfToken: () => csrfTokenRef.current,
      setCsrfToken: (token) => {
        csrfTokenRef.current = token;
      },
      setIdToken: (token) => {
        idTokenRef.current = token;
      },
      applySessionSnapshot: (snapshot) => {
        authenticatedFirebaseUidRef.current = snapshot.authenticatedUid;
        csrfTokenRef.current = snapshot.csrfToken;
        if (snapshot.idToken !== undefined) {
          idTokenRef.current = snapshot.idToken;
        }
        setCustomer(snapshot.customer);
        setActiveRequest(snapshot.activeRequest);
        setIsNewCustomer(snapshot.isNewCustomer);
      },
      clearSessionState: (options) => {
        authenticatedFirebaseUidRef.current = null;
        csrfTokenRef.current = null;
        idTokenRef.current = null;
        setCustomer(null);
        setActiveRequest(null);
        setIsNewCustomer(false);
        if (options?.clearTestTrace) {
          setLastTestTrace(null);
        }
      },
      setError: (message) => {
        setError(message);
      },
      signOutFirebase: () => signOut(auth),
    });
  }

  useEffect(() => {
    if (!import.meta.env.DEV) {
      return;
    }

    let cancelled = false;
    async function loadTestModeStatus() {
      try {
        const res = await fetch('/api/test-mode/status', {
          method: 'GET',
          credentials: 'include',
          redirect: 'manual',
        });
        if (!res.ok) {
          return;
        }
        const status = await parseSafeApiJsonResponse<TestModeStatus>(
          res,
          'تعذر التحقق من حالة وضع الاختبار.',
        );
        if (!cancelled && status.enabled) {
          setTestMode({
            enabled: true,
            databaseName: status.databaseName ?? null,
            bannerText: status.bannerText ?? null,
          });
        }
      } catch {
        if (!cancelled) {
          setTestMode({ enabled: false, databaseName: null, bannerText: null });
        }
      }
    }

    void loadTestModeStatus();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let active = true;
    const coordinator = coordinatorRef.current!;

    async function bootstrap() {
      try {
        const redirectResult = await getRedirectResult(auth);
        if (redirectResult?.user && active) {
          handledRedirectUidRef.current = redirectResult.user.uid;
          await coordinator.syncSessionForFirebaseUser(redirectResult.user, 'create');
        }
      } catch (err) {
        if (active && !isStaleSessionSyncError(err) && !(err instanceof ApiResponseError)) {
          setError(mapFirebaseAuthError(err));
        }
      }

      if (!active) {
        return undefined;
      }

      const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
        if (!active) return;

        if (firebaseUser) {
          if (interactiveSignInActiveRef.current) {
            if (active) setIsInitializing(false);
            return;
          }

          if (handledRedirectUidRef.current === firebaseUser.uid) {
            handledRedirectUidRef.current = null;
            if (active) setIsInitializing(false);
            return;
          }

          if (handledPopupUidRef.current === firebaseUser.uid) {
            handledPopupUidRef.current = null;
            if (active) setIsInitializing(false);
            return;
          }

          try {
            await coordinator.syncSessionForFirebaseUser(firebaseUser, 'restore');
          } catch (err) {
            if (active && !isStaleSessionSyncError(err) && !(err instanceof ApiResponseError)) {
              setError(mapFirebaseAuthError(err));
            }
          } finally {
            if (active) setIsInitializing(false);
          }
        } else {
          handledRedirectUidRef.current = null;
          handledPopupUidRef.current = null;
          idTokenRef.current = null;
          authenticatedFirebaseUidRef.current = null;
          await coordinator.restoreSessionFromCookie();
          if (active) setIsInitializing(false);
        }
      });

      return unsubscribe;
    }

    const unsubPromise = bootstrap();

    return () => {
      active = false;
      coordinator.dispose();
      void unsubPromise.then((unsub) => {
        if (typeof unsub === 'function') unsub();
      });
    };
  }, []);

  const signInWithGoogle = useCallback(async () => {
    const coordinator = coordinatorRef.current!;
    handledRedirectUidRef.current = null;
    handledPopupUidRef.current = null;
    setError(null);
    setIsSigningIn(true);
    interactiveSignInActiveRef.current = true;

    try {
      const credential = await signInWithPopup(auth, googleAuthProvider);
      handledPopupUidRef.current = credential.user.uid;
      await coordinator.syncSessionForFirebaseUser(credential.user, 'create');
    } catch (err) {
      if (isStaleSessionSyncError(err)) {
        return;
      }

      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? String((err as { code?: unknown }).code)
          : '';

      if (POPUP_FALLBACK_CODES.has(code)) {
        try {
          await signInWithRedirect(auth, googleAuthProvider);
          return;
        } catch (redirectErr) {
          setError(mapFirebaseAuthError(redirectErr));
        }
      } else if (!(err instanceof ApiResponseError)) {
        setError(mapFirebaseAuthError(err));
      }
    } finally {
      interactiveSignInActiveRef.current = false;
      setIsSigningIn(false);
    }
  }, []);

  const logout = useCallback(async () => {
    handledRedirectUidRef.current = null;
    handledPopupUidRef.current = null;
    await coordinatorRef.current!.logout();
  }, []);

  const refreshSession = useCallback(async () => {
    await coordinatorRef.current!.refreshSession();
  }, []);

  const buildAuthenticatedHeaders = useCallback(
    async (includeContentType: boolean, includeTestModeHeader: boolean) => {
      return coordinatorRef.current!.buildAuthenticatedHeaders(
        includeContentType,
        includeTestModeHeader,
        testMode.enabled,
      );
    },
    [testMode.enabled],
  );

  const submitBusinessRequest = useCallback(
    async (input: CreateProfileRequestInput): Promise<ProfileRequestSummary> => {
      const headers = await buildAuthenticatedHeaders(true, true);

      const response = await fetch('/api/customer/requests', {
        method: 'POST',
        credentials: 'include',
        redirect: 'manual',
        headers,
        body: JSON.stringify(input),
      });

      const responseClone = testMode.enabled ? response.clone() : null;

      try {
        const data = await parseSafeApiJsonResponse<{
          activeRequest: ProfileRequestSummary;
        }>(response, 'تعذر إرسال طلب المنشأة. يرجى المحاولة مرة أخرى.');
        if (testMode.enabled) {
          setLastTestTrace({
            method: 'POST',
            endpoint: '/api/customer/requests',
            httpStatus: response.status,
            ok: true,
            body: data,
            timestamp: new Date().toISOString(),
          });
        }
        setActiveRequest(data.activeRequest);
        return data.activeRequest;
      } catch (err) {
        if (testMode.enabled && responseClone) {
          const parsedErrBody = await responseClone.json().catch(() => null);
          setLastTestTrace({
            method: 'POST',
            endpoint: '/api/customer/requests',
            httpStatus: response.status,
            ok: false,
            body:
              parsedErrBody ??
              (err instanceof Error
                ? { error: err.message, code: err instanceof ApiResponseError ? err.code : 'ERROR' }
                : { error: 'REQUEST_FAILED' }),
            timestamp: new Date().toISOString(),
          });
        }
        if (err instanceof ApiResponseError && err.code === 'DUPLICATE_ACTIVE_REQUEST') {
          await refreshSession().catch(() => undefined);
        }
        throw err;
      }
    },
    [buildAuthenticatedHeaders, refreshSession, testMode.enabled],
  );

  const runTracedTestRequest = useCallback(
    async (
      method: 'GET' | 'POST',
      endpoint: string,
      payload?: unknown,
    ): Promise<TestApiTrace> => {
      if (!import.meta.env.DEV || !testMode.enabled) {
        throw new ApiResponseError('وضع الاختبار غير متاح في هذه البيئة.', 403, 'TEST_MODE_DISABLED');
      }

      const headers = await buildAuthenticatedHeaders(method === 'POST', true);
      const response = await fetch(endpoint, {
        method,
        credentials: 'include',
        redirect: 'manual',
        headers,
        ...(method === 'POST' && payload !== undefined ? { body: JSON.stringify(payload) } : {}),
      });

      const cloneForTrace = response.clone();
      let traceBody: unknown = null;
      try {
        traceBody = await parseSafeApiJsonResponse<unknown>(
          response,
          'تعذر تنفيذ طلب الاختبار على الخادم.',
        );
      } catch (err) {
        const rawJson = await cloneForTrace.json().catch(() => null);
        traceBody =
          rawJson ??
          ({
            error: err instanceof Error ? err.message : 'ERROR',
            code: err instanceof ApiResponseError ? err.code : 'ERROR',
          });
      }

      const trace: TestApiTrace = {
        method,
        endpoint,
        httpStatus: response.status,
        ok: response.ok,
        body: traceBody,
        timestamp: new Date().toISOString(),
      };
      setLastTestTrace(trace);
      return trace;
    },
    [buildAuthenticatedHeaders, testMode.enabled],
  );

  const testRetrieveActiveRequest = useCallback(async () => {
    const trace = await runTracedTestRequest('GET', '/api/customer/requests/active');
    if (trace.ok && trace.body && typeof trace.body === 'object' && 'activeRequest' in trace.body) {
      setActiveRequest((trace.body as { activeRequest: ProfileRequestSummary | null }).activeRequest);
    }
    return trace;
  }, [runTracedTestRequest]);

  const testRetrieveRequestById = useCallback(
    async (requestId: number) => {
      return runTracedTestRequest('GET', `/api/customer/requests/${requestId}`);
    },
    [runTracedTestRequest],
  );

  const testDuplicateSubmission = useCallback(async () => {
    return runTracedTestRequest('POST', '/api/customer/requests', {
      ...FICTIONAL_TEST_BUSINESS_PRESET,
      businessName: 'طلب مكرر اختباري (للتحقق من 409)',
    });
  }, [runTracedTestRequest]);

  const testCancelRequest = useCallback(
    async (requestId: number) => {
      const trace = await runTracedTestRequest(
        'POST',
        `/api/test-mode/requests/${requestId}/cancel`,
        {},
      );
      if (trace.ok) {
        await refreshSession().catch(() => undefined);
      }
      return trace;
    },
    [refreshSession, runTracedTestRequest],
  );

  const clearError = useCallback(() => setError(null), []);

  return (
    <AuthContext.Provider
      value={{
        customer,
        activeRequest,
        isNewCustomer,
        isInitializing,
        isSigningIn,
        error,
        testMode,
        lastTestTrace,
        clearError,
        signInWithGoogle,
        logout,
        refreshSession,
        submitBusinessRequest,
        testRetrieveActiveRequest,
        testRetrieveRequestById,
        testDuplicateSubmission,
        testCancelRequest,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
