import { pool } from '../db/index.ts';

export const REQUIRED_DEV_NODE_ENV = 'development';
export const REQUIRED_DEV_DB_NAME = 'cloud_sql_development_database';
export const PROD_DB_NAME = 'cloud_sql_production_database';
export const TEST_MODE_BANNER_TEXT = 'وضع الاختبار — البيانات تجريبية';
export const TEST_MODE_HEADER_NAME = 'x-raas-test-mode';

export type TestModeReasonCode =
  | 'ENABLED'
  | 'INVALID_NODE_ENV'
  | 'INVALID_SQL_DB_NAME'
  | 'TEST_MODE_FLAG_DISABLED'
  | 'ACTUAL_DB_MISMATCH'
  | 'DB_CHECK_FAILED';

export interface TestModeEvaluation {
  enabled: boolean;
  nodeEnv: string | null;
  configuredDbName: string | null;
  actualDbName: string | null;
  flagEnabled: boolean;
  reasonCode: TestModeReasonCode;
}

export interface EvaluateTestModeOptions {
  env?: NodeJS.ProcessEnv;
  queryCurrentDatabase?: () => Promise<string | null>;
}

export async function queryCurrentDatabaseFromPool(): Promise<string | null> {
  const result = await pool.query<{ db_name: string | null }>(
    'SELECT current_database() AS db_name',
  );
  const raw = result.rows[0]?.db_name;
  return typeof raw === 'string' && raw.trim().length > 0 ? raw.trim() : null;
}

/**
 * Strictly enforces all four Development-only Test Mode preconditions on the backend:
 * 1. NODE_ENV === 'development'
 * 2. SQL_DB_NAME === 'cloud_sql_development_database'
 * 3. ENABLE_TEST_MODE === 'true'
 * 4. Actual SQL connection current_database() === 'cloud_sql_development_database'
 *
 * Fails closed on any mismatch or database error. Production can never enable Test Mode,
 * even if ENABLE_TEST_MODE=true is accidentally configured.
 */
export async function evaluateTestMode(
  options: EvaluateTestModeOptions = {},
): Promise<TestModeEvaluation> {
  const env = options.env ?? process.env;
  const nodeEnv = env.NODE_ENV?.trim() || null;
  const configuredDbName = env.SQL_DB_NAME?.trim() || null;
  const flagEnabled = env.ENABLE_TEST_MODE?.trim() === 'true';

  if (nodeEnv !== REQUIRED_DEV_NODE_ENV) {
    return {
      enabled: false,
      nodeEnv,
      configuredDbName,
      actualDbName: null,
      flagEnabled,
      reasonCode: 'INVALID_NODE_ENV',
    };
  }

  if (configuredDbName !== REQUIRED_DEV_DB_NAME) {
    return {
      enabled: false,
      nodeEnv,
      configuredDbName,
      actualDbName: null,
      flagEnabled,
      reasonCode: 'INVALID_SQL_DB_NAME',
    };
  }

  if (!flagEnabled) {
    return {
      enabled: false,
      nodeEnv,
      configuredDbName,
      actualDbName: null,
      flagEnabled,
      reasonCode: 'TEST_MODE_FLAG_DISABLED',
    };
  }

  const queryDb = options.queryCurrentDatabase ?? queryCurrentDatabaseFromPool;
  let actualDbName: string | null = null;
  try {
    actualDbName = await queryDb();
  } catch {
    return {
      enabled: false,
      nodeEnv,
      configuredDbName,
      actualDbName: null,
      flagEnabled,
      reasonCode: 'DB_CHECK_FAILED',
    };
  }

  if (actualDbName !== REQUIRED_DEV_DB_NAME) {
    return {
      enabled: false,
      nodeEnv,
      configuredDbName,
      actualDbName,
      flagEnabled,
      reasonCode: 'ACTUAL_DB_MISMATCH',
    };
  }

  return {
    enabled: true,
    nodeEnv,
    configuredDbName,
    actualDbName,
    flagEnabled,
    reasonCode: 'ENABLED',
  };
}
