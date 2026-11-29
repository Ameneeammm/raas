import { eq, or, sql } from 'drizzle-orm';
import { db } from '../index.ts';
import { internalOperators, type InternalOperatorRow } from '../schema.ts';

export type OperatorIdentityLookupResult =
  | { status: 'active'; operator: InternalOperatorRow }
  | { status: 'inactive' }
  | { status: 'conflict' }
  | { status: 'not_found' };

export function normalizeOperatorEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function resolveOperatorIdentityMatches(
  rows: InternalOperatorRow[],
  firebaseUid: string,
  email: string,
): OperatorIdentityLookupResult {
  const normalizedEmail = normalizeOperatorEmail(email);
  const deduped = new Map<number, InternalOperatorRow>();

  for (const row of rows) {
    const uidMatches = row.firebaseUid === firebaseUid;
    const emailMatches = normalizeOperatorEmail(row.email) === normalizedEmail;
    if (uidMatches || emailMatches) {
      deduped.set(row.id, row);
    }
  }

  const matched = Array.from(deduped.values());
  if (matched.length === 0) {
    return { status: 'not_found' };
  }

  if (matched.some((row) => !row.isActive)) {
    return { status: 'inactive' };
  }

  if (matched.length > 1) {
    return { status: 'conflict' };
  }

  const [single] = matched;
  if (single.firebaseUid !== null && single.firebaseUid !== firebaseUid) {
    return { status: 'conflict' };
  }

  return { status: 'active', operator: single };
}

export async function findInternalOperatorIdentity(
  firebaseUid: string,
  email: string,
): Promise<OperatorIdentityLookupResult> {
  try {
    const normalizedEmail = normalizeOperatorEmail(email);
    const rows = await db
      .select()
      .from(internalOperators)
      .where(
        or(
          eq(internalOperators.firebaseUid, firebaseUid),
          sql`lower(trim(${internalOperators.email})) = ${normalizedEmail}`,
        ),
      )
      .limit(5);

    return resolveOperatorIdentityMatches(rows, firebaseUid, email);
  } catch (error) {
    console.error(
      'Failed to query internal operator:',
      error instanceof Error ? error.message : 'Database error',
    );
    throw new Error('Failed to verify internal operator authorization.', {
      cause: error,
    });
  }
}

export async function findActiveInternalOperator(
  firebaseUid: string,
  email: string,
): Promise<InternalOperatorRow | null> {
  const result = await findInternalOperatorIdentity(firebaseUid, email);
  return result.status === 'active' ? result.operator : null;
}
