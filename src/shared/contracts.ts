import { z } from 'zod';

export const RequestStatusEnum = z.enum([
  'draft',
  'submitted',
  'in_preparation',
  'verification_pending',
  'approved',
  'cancelled',
]);

export type RequestStatus = z.infer<typeof RequestStatusEnum>;

export const BusinessTypeEnum = z.enum([
  'storefront',
  'service_area',
  'hybrid',
]);

export type BusinessType = z.infer<typeof BusinessTypeEnum>;

export const BUSINESS_TYPE_LABELS: Record<BusinessType, string> = {
  storefront: 'استقبال العملاء في مقر النشاط',
  service_area: 'تقديم الخدمات في موقع العميل',
  hybrid: 'نشاط هجين',
};

const ARABIC_INDIC_DIGIT_MAP: Record<string, string> = {
  '٠': '0',
  '١': '1',
  '٢': '2',
  '٣': '3',
  '٤': '4',
  '٥': '5',
  '٦': '6',
  '٧': '7',
  '٨': '8',
  '٩': '9',
  '۰': '0',
  '۱': '1',
  '۲': '2',
  '۳': '3',
  '۴': '4',
  '۵': '5',
  '۶': '6',
  '۷': '7',
  '۸': '8',
  '۹': '9',
};

export function toAsciiDigits(value: string): string {
  return value.replace(/[٠-٩۰-۹]/g, (ch) => ARABIC_INDIC_DIGIT_MAP[ch] ?? ch);
}

/**
 * Normalizes Saudi mobile (5XXXXXXXX) and landline (1[1-7]XXXXXXX) phone numbers to +966XXXXXXXXX.
 * Returns null when the input is not a valid Saudi phone number.
 */
export function normalizeSaudiPhone(raw: string): string | null {
  const ascii = toAsciiDigits(raw).trim();
  if (!ascii) {
    return null;
  }

  // Allow common separators (spaces, hyphens, parentheses) and optional leading +
  if (!/^[+\d\s()-]+$/.test(ascii)) {
    return null;
  }

  const hasPlus = ascii.startsWith('+');
  const digitsOnly = ascii.replace(/\D/g, '');

  let nationalNumber: string | null = null;

  if (hasPlus) {
    if (digitsOnly.startsWith('966') && digitsOnly.length === 12) {
      nationalNumber = digitsOnly.slice(3);
    }
  } else if (digitsOnly.startsWith('00966') && digitsOnly.length === 14) {
    nationalNumber = digitsOnly.slice(5);
  } else if (digitsOnly.startsWith('966') && digitsOnly.length === 12) {
    nationalNumber = digitsOnly.slice(3);
  } else if (digitsOnly.startsWith('0') && digitsOnly.length === 10) {
    nationalNumber = digitsOnly.slice(1);
  } else if (digitsOnly.length === 9) {
    nationalNumber = digitsOnly;
  }

  if (!nationalNumber) {
    return null;
  }

  // Saudi mobile: 5XXXXXXXX (9 digits), Saudi landline: 1[1-7]XXXXXXX (9 digits)
  if (!/^(5\d{8}|1[1-7]\d{7})$/.test(nationalNumber)) {
    return null;
  }

  return `+966${nationalNumber}`;
}

/**
 * Validates and normalizes an optional website URL.
 * Rejects non-HTTP(S) schemes, embedded credentials, and malformed hostnames.
 */
export function normalizeOptionalWebsiteUrl(
  raw: string | null | undefined,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) {
    return { ok: true, value: null };
  }

  if (trimmed.length > 255) {
    return {
      ok: false,
      message: 'رابط الموقع الإلكتروني طويل جداً.',
    };
  }

  if (/\s/.test(trimmed)) {
    return {
      ok: false,
      message: 'يرجى إدخال رابط موقع إلكتروني صحيح بدون مسافات.',
    };
  }

  const hasAnyScheme = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed);
  const candidate = hasAnyScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      ok: false,
      message: 'يرجى إدخال رابط موقع إلكتروني صحيح (مثال: https://example.sa).',
    };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      ok: false,
      message: 'يجب أن يبدأ رابط الموقع الإلكتروني بـ https:// أو http://.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      message: 'رابط الموقع الإلكتروني غير صالح.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    !host.includes('.') ||
    host.startsWith('.') ||
    host.endsWith('.') ||
    host === 'localhost'
  ) {
    return {
      ok: false,
      message: 'يرجى إدخال نطاق موقع إلكتروني صحيح (مثال: https://example.sa).',
    };
  }

  return { ok: true, value: parsed.toString() };
}

function requiredTrimmedText(fieldLabel: string, minLen: number, maxLen: number) {
  return z
    .string({ error: `يرجى إدخال ${fieldLabel}.` })
    .transform((val) => val.trim().replace(/\s+/g, ' '))
    .refine((val) => val.length > 0, { message: `يرجى إدخال ${fieldLabel}.` })
    .refine((val) => val.length >= minLen, {
      message: `يجب أن لا يقل ${fieldLabel} عن ${minLen} أحرف.`,
    })
    .refine((val) => val.length <= maxLen, {
      message: `يجب أن لا يتجاوز ${fieldLabel} ${maxLen} حرفاً.`,
    });
}

export const CreateProfileRequestInputSchema = z.object({
  businessName: requiredTrimmedText('اسم النشاط التجاري', 2, 120),
  businessCategory: requiredTrimmedText('فئة النشاط التجاري', 2, 100),
  businessType: z.enum(['storefront', 'service_area', 'hybrid'], {
    error: 'يرجى اختيار نوع النشاط التجاري.',
  }),
  city: requiredTrimmedText('المدينة', 2, 80),
  district: requiredTrimmedText('الحي', 2, 80),
  addressOrServiceArea: requiredTrimmedText('العنوان أو نطاق تقديم الخدمة', 4, 250),
  phone: z
    .string({ error: 'يرجى إدخال رقم الهاتف السعودي.' })
    .transform((val, ctx) => {
      const normalized = normalizeSaudiPhone(val);
      if (!normalized) {
        ctx.addIssue({
          code: 'custom',
          message: 'يرجى إدخال رقم هاتف سعودي صحيح يبدأ بـ +966 أو 05 (مثال: +9665XXXXXXXX).',
        });
        return z.NEVER;
      }
      return normalized;
    }),
  workingHours: requiredTrimmedText('ساعات العمل', 3, 160),
  websiteUrl: z
    .union([z.string(), z.null(), z.undefined()])
    .transform((val, ctx) => {
      const res = normalizeOptionalWebsiteUrl(val);
      if (!res.ok) {
        ctx.addIssue({
          code: 'custom',
          message: res.message,
        });
        return z.NEVER;
      }
      return res.value;
    }),
});

export type CreateProfileRequestInput = z.input<typeof CreateProfileRequestInputSchema>;
export type NormalizedProfileRequestInput = z.output<typeof CreateProfileRequestInputSchema>;

export const CustomerProfileSchema = z.object({
  id: z.number().int().positive(),
  email: z.string().email(),
  displayName: z.string().nullable(),
  photoUrl: z.string().url().nullable().or(z.literal('')).nullable(),
  locale: z.string(),
  createdAt: z.string(),
  lastLoginAt: z.string(),
});

export type CustomerProfile = z.infer<typeof CustomerProfileSchema>;

export const ProfileRequestSummarySchema = z.object({
  id: z.number().int().positive(),
  status: RequestStatusEnum,
  businessName: z.string().nullable(),
  businessCategory: z.string().nullable(),
  businessType: BusinessTypeEnum.nullable(),
  city: z.string().nullable(),
  district: z.string().nullable(),
  addressOrServiceArea: z.string().nullable(),
  phone: z.string().nullable(),
  workingHours: z.string().nullable(),
  websiteUrl: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export type ProfileRequestSummary = z.infer<typeof ProfileRequestSummarySchema>;

export const CustomerSessionResponseSchema = z.object({
  customer: CustomerProfileSchema,
  activeRequest: ProfileRequestSummarySchema.nullable(),
  isNewCustomer: z.boolean(),
  csrfToken: z.string().nullable().optional(),
});

export type CustomerSessionResponse = z.infer<typeof CustomerSessionResponseSchema>;

export const ApiErrorSchema = z.object({
  error: z.string(),
  code: z.string().optional(),
  fieldErrors: z.record(z.string(), z.string()).optional(),
});

export type ApiErrorResponse = z.infer<typeof ApiErrorSchema>;

export const OperatorIdentitySchema = z.object({
  id: z.number().int().positive(),
  email: z.string().email(),
  role: z.enum(['operator', 'admin']),
});

export type OperatorIdentity = z.infer<typeof OperatorIdentitySchema>;

export function formatSaudiCurrency(amount: number): string {
  return `${new Intl.NumberFormat('ar-SA', {
    minimumFractionDigits: 0,
    maximumFractionDigits: 2,
  }).format(amount)} ر.س`;
}

export const TestModeStatusSchema = z.object({
  enabled: z.boolean(),
  databaseName: z.string().nullable().optional(),
  bannerText: z.string().nullable().optional(),
});

export type TestModeStatus = z.infer<typeof TestModeStatusSchema>;

export const FICTIONAL_TEST_BUSINESS_PRESET: CreateProfileRequestInput = {
  businessName: 'مخبز السعادة التجريبي (بيانات اختبار)',
  businessCategory: 'مخبز وحلويات',
  businessType: 'storefront',
  city: 'الرياض',
  district: 'الياسمين',
  addressOrServiceArea: 'شارع الاختبار التجريبي، مبنى 101 — بيانات وهمية للاختبار',
  phone: '0500000123',
  workingHours: 'السبت - الخميس 8:00 ص - 10:00 م',
  websiteUrl: 'https://test-business.invalid',
};
