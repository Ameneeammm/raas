import { and, desc, eq, ne } from 'drizzle-orm';
import { db } from '../index.ts';
import {
  customers,
  profileRequests,
  type CustomerRow,
  type ProfileRequestRow,
} from '../schema.ts';

export interface UpsertCustomerInput {
  firebaseUid: string;
  email: string;
  displayName: string | null;
  photoUrl: string | null;
}

export interface UpsertCustomerResult {
  customer: CustomerRow;
  isNewCustomer: boolean;
}

export async function upsertCustomerFromAuth(
  input: UpsertCustomerInput,
): Promise<UpsertCustomerResult> {
  try {
    const existing = await db
      .select({ id: customers.id })
      .from(customers)
      .where(eq(customers.firebaseUid, input.firebaseUid))
      .limit(1);

    const now = new Date();
    const rows = await db
      .insert(customers)
      .values({
        firebaseUid: input.firebaseUid,
        email: input.email,
        displayName: input.displayName,
        photoUrl: input.photoUrl,
        locale: 'ar-SA',
        createdAt: now,
        updatedAt: now,
        lastLoginAt: now,
      })
      .onConflictDoUpdate({
        target: customers.firebaseUid,
        set: {
          email: input.email,
          displayName: input.displayName,
          photoUrl: input.photoUrl,
          updatedAt: now,
          lastLoginAt: now,
        },
      })
      .returning();

    return {
      customer: rows[0],
      isNewCustomer: existing.length === 0,
    };
  } catch (error) {
    console.error(
      'Failed to upsert customer record:',
      error instanceof Error ? error.message : 'Database error',
    );
    throw new Error('تعذر حفظ بيانات الحساب في الوقت الحالي. يرجى المحاولة لاحقاً.', {
      cause: error,
    });
  }
}

export async function getCustomerByUid(firebaseUid: string): Promise<CustomerRow | null> {
  try {
    const rows = await db
      .select()
      .from(customers)
      .where(eq(customers.firebaseUid, firebaseUid))
      .limit(1);

    return rows[0] ?? null;
  } catch (error) {
    console.error(
      'Failed to query customer by UID:',
      error instanceof Error ? error.message : 'Database error',
    );
    throw new Error('تعذر استرجاع بيانات الحساب في الوقت الحالي.', {
      cause: error,
    });
  }
}

export async function getActiveRequestForCustomer(
  customerId: number,
): Promise<ProfileRequestRow | null> {
  try {
    const rows = await db
      .select()
      .from(profileRequests)
      .where(
        and(
          eq(profileRequests.customerId, customerId),
          ne(profileRequests.status, 'cancelled'),
        ),
      )
      .orderBy(desc(profileRequests.updatedAt))
      .limit(1);

    return rows[0] ?? null;
  } catch (error) {
    console.error(
      'Failed to query active profile request:',
      error instanceof Error ? error.message : 'Database error',
    );
    throw new Error('تعذر استرجاع حالة الطلب في الوقت الحالي.', {
      cause: error,
    });
  }
}
