import { and, count, desc, eq, gt, inArray, isNotNull, isNull, lte, ne, sql } from 'drizzle-orm';
import { db } from '../index.ts';
import { customerSessions, type CustomerSessionRow } from '../schema.ts';

export const MAX_ACTIVE_SESSIONS_PER_CUSTOMER = 10;
export const REVOKED_SESSION_RETENTION_DAYS = 30;
export const SESSION_ADVISORY_LOCK_NAMESPACE = 1;

const MAX_PG_INT32 = 2_147_483_647;

export interface CreateCustomerSessionInput {
  customerId: number;
  sidHash: string;
  createdAt: Date;
  expiresAt: Date;
}

export interface MaintainCustomerSessionsInput {
  customerId: number;
  preserveSidHash?: string;
  maxActiveSessions?: number;
  revokedRetentionDays?: number;
  now?: Date;
}

export interface MaintainCustomerSessionsResult {
  deletedExpiredCount: number;
  deletedOldRevokedCount: number;
  revokedExcessActiveCount: number;
  remainingActiveCount: number;
}

export async function createCustomerSessionRecord(
  input: CreateCustomerSessionInput,
): Promise<CustomerSessionRow> {
  try {
    const rows = await db
      .insert(customerSessions)
      .values({
        customerId: input.customerId,
        sidHash: input.sidHash,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
      })
      .returning();

    if (!rows[0]) {
      throw new Error('Insert into customer_sessions returned no row.');
    }

    return rows[0];
  } catch (error) {
    console.error('Failed to persist customer session record');
    throw new Error('تعذر حفظ الجلسة في قاعدة البيانات.', {
      cause: error,
    });
  }
}

export async function findCustomerSessionByHash(
  sidHash: string,
): Promise<CustomerSessionRow | null> {
  try {
    const rows = await db
      .select()
      .from(customerSessions)
      .where(eq(customerSessions.sidHash, sidHash))
      .limit(1);

    return rows[0] ?? null;
  } catch (error) {
    console.error('Failed to look up customer session record');
    throw new Error('تعذر التحقق من سجل الجلسة في قاعدة البيانات.', {
      cause: error,
    });
  }
}

export async function revokeCustomerSessionByHash(
  sidHash: string,
  customerId: number,
): Promise<boolean> {
  try {
    const rows = await db
      .update(customerSessions)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(customerSessions.sidHash, sidHash),
          eq(customerSessions.customerId, customerId),
          isNull(customerSessions.revokedAt),
        ),
      )
      .returning({ id: customerSessions.id });

    return rows.length > 0;
  } catch (error) {
    console.error('Failed to revoke customer session record');
    throw new Error('تعذر إلغاء الجلسة في قاعدة البيانات.', {
      cause: error,
    });
  }
}

export async function maintainCustomerSessions(
  input: MaintainCustomerSessionsInput,
): Promise<MaintainCustomerSessionsResult> {
  if (
    !Number.isSafeInteger(input.customerId) ||
    input.customerId <= 0 ||
    input.customerId > MAX_PG_INT32
  ) {
    throw new Error('Invalid customerId for session maintenance.');
  }

  const now = input.now ?? new Date();
  const maxActiveSessions = Math.max(
    1,
    Math.floor(input.maxActiveSessions ?? MAX_ACTIVE_SESSIONS_PER_CUSTOMER),
  );
  const retentionDays = Math.max(
    1,
    Math.floor(input.revokedRetentionDays ?? REVOKED_SESSION_RETENTION_DAYS),
  );
  const revokedCutoff = new Date(now.getTime() - retentionDays * 24 * 60 * 60 * 1000);
  const preserveSidHash = input.preserveSidHash?.trim() || undefined;

  try {
    return await db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT pg_advisory_xact_lock(${SESSION_ADVISORY_LOCK_NAMESPACE}::integer, ${input.customerId}::integer)`,
      );

      // 1. Delete expired sessions (expires_at <= now), never deleting preserveSidHash if specified.
      const deletedExpiredRows = await tx
        .delete(customerSessions)
        .where(
          and(
            eq(customerSessions.customerId, input.customerId),
            lte(customerSessions.expiresAt, now),
            preserveSidHash ? ne(customerSessions.sidHash, preserveSidHash) : undefined,
          ),
        )
        .returning({ id: customerSessions.id });

      // 2. Delete old revoked sessions older than retention cutoff (revoked_at <= now - 30d),
      // leaving recent revoked sessions (< 30d) intact for auditing and never deleting active sessions.
      const deletedOldRevokedRows = await tx
        .delete(customerSessions)
        .where(
          and(
            eq(customerSessions.customerId, input.customerId),
            isNotNull(customerSessions.revokedAt),
            lte(customerSessions.revokedAt, revokedCutoff),
            preserveSidHash ? ne(customerSessions.sidHash, preserveSidHash) : undefined,
          ),
        )
        .returning({ id: customerSessions.id });

      // 3. Check whether preserveSidHash itself is still active so an already-superseded burst tx
      // uses keepOtherLimit = maxActiveSessions rather than accidentally shrinking active sessions to 9.
      let isPreserveActive = false;
      if (preserveSidHash) {
        const preservedRows = await tx
          .select({ id: customerSessions.id })
          .from(customerSessions)
          .where(
            and(
              eq(customerSessions.customerId, input.customerId),
              eq(customerSessions.sidHash, preserveSidHash),
              isNull(customerSessions.revokedAt),
              gt(customerSessions.expiresAt, now),
            ),
          )
          .limit(1);
        isPreserveActive = preservedRows.length > 0;
      }

      const keepOtherLimit = isPreserveActive
        ? Math.max(0, maxActiveSessions - 1)
        : maxActiveSessions;

      // 4. Revoke oldest excess active sessions beyond keepOtherLimit (never deleting active sessions).
      const otherActiveRows = await tx
        .select({ id: customerSessions.id })
        .from(customerSessions)
        .where(
          and(
            eq(customerSessions.customerId, input.customerId),
            isNull(customerSessions.revokedAt),
            gt(customerSessions.expiresAt, now),
            preserveSidHash ? ne(customerSessions.sidHash, preserveSidHash) : undefined,
          ),
        )
        .orderBy(desc(customerSessions.createdAt), desc(customerSessions.id));

      const excessIds = otherActiveRows.slice(keepOtherLimit).map((row) => row.id);
      let revokedExcessActiveCount = 0;

      if (excessIds.length > 0) {
        const revokedRows = await tx
          .update(customerSessions)
          .set({ revokedAt: now })
          .where(
            and(
              eq(customerSessions.customerId, input.customerId),
              inArray(customerSessions.id, excessIds),
              isNull(customerSessions.revokedAt),
            ),
          )
          .returning({ id: customerSessions.id });
        revokedExcessActiveCount = revokedRows.length;
      }

      const remainingRows = await tx
        .select({ total: count() })
        .from(customerSessions)
        .where(
          and(
            eq(customerSessions.customerId, input.customerId),
            isNull(customerSessions.revokedAt),
            gt(customerSessions.expiresAt, now),
          ),
        );

      return {
        deletedExpiredCount: deletedExpiredRows.length,
        deletedOldRevokedCount: deletedOldRevokedRows.length,
        revokedExcessActiveCount,
        remainingActiveCount: Number(remainingRows[0]?.total ?? 0),
      };
    });
  } catch (error) {
    console.error('Failed to maintain customer sessions');
    throw new Error('تعذر تنظيف أو ضبط حدود الجلسات في قاعدة البيانات.', {
      cause: error,
    });
  }
}
