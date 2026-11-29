import fs from 'node:fs';
import path from 'node:path';

export interface ValidatedServerEnv {
  isProduction: boolean;
  port: number;
  sqlHost: string;
  sqlDbName: string;
  sqlUser: string;
  sqlPassword: string;
  appUrl: string | null;
  trustedOrigin: string | null;
  sessionSecretConfigured: boolean;
}

export interface ValidateEnvOptions {
  env?: NodeJS.ProcessEnv;
  rootDir?: string;
  checkDist?: boolean;
}

const HEX_ONLY_REGEX = /^[0-9a-f]+$/i;

export function isStrongSessionSecret(secret: string): { valid: boolean; reason?: string } {
  const trimmed = secret.trim();
  if (!trimmed) {
    return { valid: false, reason: 'SESSION_SECRET is empty.' };
  }

  // If formatted as hexadecimal, 32 bytes requires at least 64 hex characters.
  if (HEX_ONLY_REGEX.test(trimmed)) {
    if (trimmed.length < 64) {
      return {
        valid: false,
        reason:
          'SESSION_SECRET hex string must be at least 64 characters (32 bytes of secret material).',
      };
    }
  } else if (Buffer.byteLength(trimmed, 'utf8') < 32) {
    return {
      valid: false,
      reason: 'SESSION_SECRET must provide at least 32 bytes of secret material.',
    };
  }

  // Reject trivial repeating-character secrets (e.g., "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").
  if (new Set(trimmed).size < 8) {
    return {
      valid: false,
      reason: 'SESSION_SECRET has insufficient entropy.',
    };
  }

  return { valid: true };
}

function requireNonEmptyEnv(env: NodeJS.ProcessEnv, keys: string[]): void {
  const missing = keys.filter((key) => !env[key] || env[key]!.trim() === '');
  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variable(s): ${missing.join(', ')}`,
    );
  }
}

export function validateAppUrl(
  rawAppUrl: string | undefined,
  isProduction: boolean,
): { appUrl: string | null; trustedOrigin: string | null } {
  const trimmed = rawAppUrl?.trim();
  if (!trimmed) {
    if (isProduction) {
      throw new Error('Missing required environment variable in production: APP_URL');
    }
    return { appUrl: null, trustedOrigin: null };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('APP_URL must be a valid absolute URL.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('APP_URL must not contain embedded credentials.');
  }

  if (isProduction) {
    if (parsed.protocol !== 'https:') {
      throw new Error('APP_URL must use HTTPS in production.');
    }
  } else if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('APP_URL must use HTTP or HTTPS.');
  }

  if (!parsed.hostname) {
    throw new Error('APP_URL must specify a valid hostname.');
  }

  return {
    appUrl: parsed.toString(),
    trustedOrigin: parsed.origin,
  };
}

export function validateServerEnv(options: ValidateEnvOptions = {}): ValidatedServerEnv {
  const env = options.env ?? process.env;
  const rootDir = options.rootDir ?? process.cwd();
  const isProduction = env.NODE_ENV === 'production';
  const checkDist = options.checkDist ?? isProduction;

  requireNonEmptyEnv(env, ['SQL_HOST', 'SQL_DB_NAME', 'SQL_USER', 'SQL_PASSWORD']);

  const { appUrl, trustedOrigin } = validateAppUrl(env.APP_URL, isProduction);

  const rawSecret = env.SESSION_SECRET?.trim() ?? '';
  let sessionSecretConfigured = false;

  if (isProduction) {
    if (!rawSecret) {
      throw new Error(
        'Missing required environment variable in production: SESSION_SECRET (expected at least 32 bytes / 64 hex characters).',
      );
    }
    const strength = isStrongSessionSecret(rawSecret);
    if (!strength.valid) {
      throw new Error(strength.reason || 'SESSION_SECRET is too weak for production.');
    }
    sessionSecretConfigured = true;
  } else if (rawSecret) {
    const strength = isStrongSessionSecret(rawSecret);
    if (!strength.valid) {
      throw new Error(strength.reason || 'Configured SESSION_SECRET is invalid.');
    }
    sessionSecretConfigured = true;
  }

  if (checkDist) {
    const distIndexPath = path.resolve(rootDir, 'dist', 'index.html');
    if (!fs.existsSync(distIndexPath)) {
      throw new Error(
        'Production frontend build is missing (expected dist/index.html). Run "npm run build" before starting in production.',
      );
    }
  }

  const rawPort = env.PORT?.trim();
  const parsedPort = rawPort ? Number(rawPort) : NaN;
  const port =
    rawPort !== undefined &&
    rawPort !== '' &&
    Number.isInteger(parsedPort) &&
    parsedPort >= 0 &&
    parsedPort <= 65535
      ? parsedPort
      : 3000;

  return {
    isProduction,
    port,
    sqlHost: env.SQL_HOST!.trim(),
    sqlDbName: env.SQL_DB_NAME!.trim(),
    sqlUser: env.SQL_USER!.trim(),
    sqlPassword: env.SQL_PASSWORD!,
    appUrl,
    trustedOrigin,
    sessionSecretConfigured,
  };
}
