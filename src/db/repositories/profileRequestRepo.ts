import { and, eq, ne } from 'drizzle-orm';
import { db } from '../index.ts';
import { profileRequests, type ProfileRequestRow } from '../schema.ts';
import type { NormalizedProfileRequestInput } from '../../shared/contracts.ts';

export class DuplicateActiveRequestError extends Error {
  readonly code = 'DUPLICATE_ACTIVE_REQUEST';

  constructor(message = 'يوجد طلب نشط مسجل مسبقاً لهذا العميل.') {
    super(message);
    this.name = 'DuplicateActiveRequestError';
  }
}

export interface CreateCustomerProfileRequestInput extends NormalizedProfileRequestInput {
  customerId: number;
}

function isPgUniqueViolation(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const candidate = current as { code?: unknown; cause?: unknown };
    if (candidate.code === '23505') {
      return true;
    }
    current = candidate.cause;
  }
  return false;
}

export async function createCustomerProfileRequest(
  input: CreateCustomerProfileRequestInput,
): Promise<ProfileRequestRow> {
  try {
    return await db.transaction(async (tx) => {
      const existingActive = await tx
        .select({ id: profileRequests.id })
        .from(profileRequests)
        .where(
          and(
            eq(profileRequests.customerId, input.customerId),
            ne(profileRequests.status, 'cancelled'),
          ),
        )
        .limit(1);

      if (existingActive.length > 0) {
        throw new DuplicateActiveRequestError();
      }

      const now = new Date();
      const rows = await tx
        .insert(profileRequests)
        .values({
          customerId: input.customerId,
          status: 'submitted',
          businessName: input.businessName,
          businessCategory: input.businessCategory,
          businessType: input.businessType,
          city: input.city,
          district: input.district,
          addressOrServiceArea: input.addressOrServiceArea,
          phone: input.phone,
          workingHours: input.workingHours,
          websiteUrl: input.websiteUrl,
          createdAt: now,
          updatedAt: now,
        })
        .returning();

      if (!rows[0]) {
        throw new Error('Insert into profile_requests returned no row.');
      }

      return rows[0];
    });
  } catch (error) {
    if (error instanceof DuplicateActiveRequestError) {
      throw error;
    }
    if (isPgUniqueViolation(error)) {
      throw new DuplicateActiveRequestError();
    }
    console.error('Failed to create customer profile request');
    throw new Error('تعذر حفظ طلب المنشأة في قاعدة البيانات.', {
      cause: error,
    });
  }
}

export async function getProfileRequestByIdForCustomer(
  requestId: number,
  customerId: number,
): Promise<ProfileRequestRow | null> {
  try {
    const rows = await db
      .select()
      .from(profileRequests)
      .where(
        and(
          eq(profileRequests.id, requestId),
          eq(profileRequests.customerId, customerId),
        ),
      )
      .limit(1);

    return rows[0] ?? null;
  } catch (error) {
    console.error('Failed to look up customer profile request by id');
    throw new Error('تعذر استرجاع بيانات الطلب في الوقت الحالي.', {
      cause: error,
    });
  }
}

export async function cancelCustomerProfileRequest(
  requestId: number,
  customerId: number,
): Promise<ProfileRequestRow | null> {
  try {
    const rows = await db
      .update(profileRequests)
      .set({
        status: 'cancelled',
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(profileRequests.id, requestId),
          eq(profileRequests.customerId, customerId),
          ne(profileRequests.status, 'cancelled'),
        ),
      )
      .returning();

    return rows[0] ?? null;
  } catch (error) {
    console.error('Failed to cancel customer profile request in test mode');
    throw new Error('تعذر إلغاء الطلب التجريبي في قاعدة البيانات.', {
      cause: error,
    });
  }
}
