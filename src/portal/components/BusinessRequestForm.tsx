import { AlertCircle, Check, FlaskConical, Loader2 } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import {
  BUSINESS_TYPE_LABELS,
  CreateProfileRequestInputSchema,
  FICTIONAL_TEST_BUSINESS_PRESET,
  type BusinessType,
  type CreateProfileRequestInput,
  type ProfileRequestSummary,
} from '../../shared/contracts.ts';
import { ApiResponseError } from '../context/AuthContext.tsx';

interface BusinessRequestFormProps {
  onSubmitRequest: (input: CreateProfileRequestInput) => Promise<ProfileRequestSummary>;
  onSubmittedSuccess: () => void;
  isTestMode?: boolean;
}

type FormFieldKey = keyof CreateProfileRequestInput;

const INITIAL_VALUES: {
  businessName: string;
  businessCategory: string;
  businessType: BusinessType;
  city: string;
  district: string;
  addressOrServiceArea: string;
  phone: string;
  workingHours: string;
  websiteUrl: string;
} = {
  businessName: '',
  businessCategory: '',
  businessType: 'storefront',
  city: '',
  district: '',
  addressOrServiceArea: '',
  phone: '',
  workingHours: '',
  websiteUrl: '',
};

const SAUDI_CITY_SUGGESTIONS = [
  'الرياض',
  'جدة',
  'مكة المكرمة',
  'المدينة المنورة',
  'الدمام',
  'الخبر',
  'الظهران',
  'أبها',
  'تبوك',
  'بريدة',
  'الطائف',
  'الأحساء',
  'حائل',
  'نجران',
  'جازان',
  'الجبيل',
  'ينبع',
] as const;

const CATEGORY_SUGGESTIONS = [
  'مطعم',
  'مقهى',
  'عيادة طبية',
  'صيدلية',
  'صالون تجميل',
  'مقاولات عامة',
  'صيانة أجهزة وتكييف',
  'متجر تجزئة',
  'مكتب خدمات واستشارات',
  'ورشة سيارات',
] as const;

const BUSINESS_TYPE_OPTIONS: { value: BusinessType; label: string; hint: string }[] = [
  {
    value: 'storefront',
    label: BUSINESS_TYPE_LABELS.storefront,
    hint: 'يوجد مقر أو متجر فعلي يزوره العملاء خلال ساعات العمل.',
  },
  {
    value: 'service_area',
    label: BUSINESS_TYPE_LABELS.service_area,
    hint: 'يصل فريق العمل إلى موقع العميل دون استقبال زيارات في المقر.',
  },
  {
    value: 'hybrid',
    label: BUSINESS_TYPE_LABELS.hybrid,
    hint: 'يستقبل العملاء في المقر ويقدم خدمات ميدانية في نطاق محدد.',
  },
];

export function BusinessRequestForm({
  onSubmitRequest,
  onSubmittedSuccess,
  isTestMode = false,
}: BusinessRequestFormProps) {
  const [values, setValues] = useState(INITIAL_VALUES);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<FormFieldKey, string>>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  function fillFictionalTestPreset() {
    if (!import.meta.env.DEV || !isTestMode) {
      return;
    }
    setValues({
      businessName: FICTIONAL_TEST_BUSINESS_PRESET.businessName,
      businessCategory: FICTIONAL_TEST_BUSINESS_PRESET.businessCategory,
      businessType: FICTIONAL_TEST_BUSINESS_PRESET.businessType,
      city: FICTIONAL_TEST_BUSINESS_PRESET.city,
      district: FICTIONAL_TEST_BUSINESS_PRESET.district,
      addressOrServiceArea: FICTIONAL_TEST_BUSINESS_PRESET.addressOrServiceArea,
      phone: FICTIONAL_TEST_BUSINESS_PRESET.phone,
      workingHours: FICTIONAL_TEST_BUSINESS_PRESET.workingHours,
      websiteUrl:
        typeof FICTIONAL_TEST_BUSINESS_PRESET.websiteUrl === 'string'
          ? FICTIONAL_TEST_BUSINESS_PRESET.websiteUrl
          : '',
    });
    setFieldErrors({});
    setSubmitError(null);
  }

  function updateField<K extends FormFieldKey>(key: K, value: (typeof INITIAL_VALUES)[K]) {
    setValues((prev) => ({ ...prev, [key]: value }));
    if (fieldErrors[key]) {
      setFieldErrors((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
    if (submitError) {
      setSubmitError(null);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitError(null);

    const parsed = CreateProfileRequestInputSchema.safeParse(values);
    if (!parsed.success) {
      const nextErrors: Partial<Record<FormFieldKey, string>> = {};
      for (const issue of parsed.error.issues) {
        const key = issue.path[0] as FormFieldKey | undefined;
        if (key && !nextErrors[key]) {
          nextErrors[key] = issue.message;
        }
      }
      setFieldErrors(nextErrors);
      setSubmitError('يرجى مراجعة الحقول الموضحة أدناه وإكمال البيانات المطلوبة.');
      return;
    }

    setFieldErrors({});
    setIsSubmitting(true);

    try {
      await onSubmitRequest(values);
      onSubmittedSuccess();
    } catch (err) {
      if (err instanceof ApiResponseError) {
        if (err.fieldErrors) {
          setFieldErrors(err.fieldErrors as Partial<Record<FormFieldKey, string>>);
        }
        setSubmitError(err.message);
      } else if (err instanceof Error && err.message) {
        setSubmitError(err.message);
      } else {
        setSubmitError('تعذر إرسال الطلب في الوقت الحالي. يرجى المحاولة لاحقاً.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  const addressHint =
    values.businessType === 'service_area'
      ? 'اذكر الأحياء أو المدن التي تغطيها خدماتكم (مثال: شمال وشرق الرياض).'
      : 'اذكر اسم الشارع ورقم المبنى أو المعلم القريب، أو نطاق الخدمة للمنشآت الهجينة.';

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-6">
      <div className="space-y-1.5 border-b border-[#EEF2F0] pb-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-lg font-bold text-[#0F1E19] sm:text-xl">
            نموذج بيانات النشاط التجاري
          </h2>
          {import.meta.env.DEV && isTestMode && (
            <button
              type="button"
              onClick={fillFictionalTestPreset}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-950 transition-colors hover:bg-amber-100"
            >
              <FlaskConical className="h-3.5 w-3.5 text-amber-700" aria-hidden="true" />
              <span>تعبئة بيانات اختبارية وهمية</span>
            </button>
          )}
        </div>
        <p className="text-sm leading-relaxed text-[#51635C]">
          أدخل بيانات منشأتك بدقة كما ترغب في ظهورها لعملائك على بحث وخرائط Google.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
        {/* 1. اسم النشاط التجاري */}
        <div className="sm:col-span-2 space-y-1.5">
          <label htmlFor="businessName" className="block text-sm font-semibold text-[#0F1E19]">
            اسم النشاط التجاري <span className="text-red-700">*</span>
          </label>
          <input
            id="businessName"
            name="businessName"
            type="text"
            required
            autoComplete="organization"
            value={values.businessName}
            onChange={(e) => updateField('businessName', e.target.value)}
            placeholder="مثال: مطعم ومشويات النخيل"
            aria-invalid={Boolean(fieldErrors.businessName)}
            aria-describedby={fieldErrors.businessName ? 'businessName-error' : undefined}
            className="min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          {fieldErrors.businessName && (
            <p id="businessName-error" className="text-xs font-medium text-red-700">
              {fieldErrors.businessName}
            </p>
          )}
        </div>

        {/* 2. فئة النشاط التجاري */}
        <div className="sm:col-span-2 space-y-1.5">
          <label htmlFor="businessCategory" className="block text-sm font-semibold text-[#0F1E19]">
            فئة النشاط التجاري <span className="text-red-700">*</span>
          </label>
          <input
            id="businessCategory"
            name="businessCategory"
            type="text"
            required
            list="saudi-category-suggestions"
            value={values.businessCategory}
            onChange={(e) => updateField('businessCategory', e.target.value)}
            placeholder="مثال: مطعم، عيادة طبية، مقاولات عامة"
            aria-invalid={Boolean(fieldErrors.businessCategory)}
            aria-describedby={fieldErrors.businessCategory ? 'businessCategory-error' : undefined}
            className="min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          <datalist id="saudi-category-suggestions">
            {CATEGORY_SUGGESTIONS.map((cat) => (
              <option key={cat} value={cat} />
            ))}
          </datalist>
          {fieldErrors.businessCategory && (
            <p id="businessCategory-error" className="text-xs font-medium text-red-700">
              {fieldErrors.businessCategory}
            </p>
          )}
        </div>

        {/* 3. نوع النشاط */}
        <fieldset className="sm:col-span-2 space-y-2.5">
          <legend className="text-sm font-semibold text-[#0F1E19]">
            نوع النشاط <span className="text-red-700">*</span>
          </legend>
          <div className="grid grid-cols-1 gap-2.5">
            {BUSINESS_TYPE_OPTIONS.map((option) => {
              const selected = values.businessType === option.value;
              return (
                <label
                  key={option.value}
                  className={`flex min-h-[48px] cursor-pointer items-start gap-3 rounded-xl border p-3.5 transition-colors duration-150 ${
                    selected
                      ? 'border-[#0F5132] bg-[#F3F8F5]'
                      : 'border-[#DDE5E1] bg-white hover:border-[#B5C4BC]'
                  }`}
                >
                  <input
                    type="radio"
                    name="businessType"
                    value={option.value}
                    checked={selected}
                    onChange={() => updateField('businessType', option.value)}
                    className="sr-only"
                  />
                  <span
                    aria-hidden="true"
                    className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition-colors ${
                      selected
                        ? 'border-[#0F5132] bg-[#0F5132] text-white'
                        : 'border-[#9FB0A8] bg-white'
                    }`}
                  >
                    {selected && <Check className="h-3 w-3" />}
                  </span>
                  <span className="space-y-0.5">
                    <span className="block text-sm font-semibold text-[#0F1E19]">
                      {option.label}
                    </span>
                    <span className="block text-xs leading-relaxed text-[#51635C]">
                      {option.hint}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
          {fieldErrors.businessType && (
            <p className="text-xs font-medium text-red-700">{fieldErrors.businessType}</p>
          )}
        </fieldset>

        {/* 4. المدينة */}
        <div className="space-y-1.5">
          <label htmlFor="city" className="block text-sm font-semibold text-[#0F1E19]">
            المدينة <span className="text-red-700">*</span>
          </label>
          <input
            id="city"
            name="city"
            type="text"
            required
            list="saudi-city-suggestions"
            value={values.city}
            onChange={(e) => updateField('city', e.target.value)}
            placeholder="مثال: الرياض"
            aria-invalid={Boolean(fieldErrors.city)}
            aria-describedby={fieldErrors.city ? 'city-error' : undefined}
            className="min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          <datalist id="saudi-city-suggestions">
            {SAUDI_CITY_SUGGESTIONS.map((city) => (
              <option key={city} value={city} />
            ))}
          </datalist>
          {fieldErrors.city && (
            <p id="city-error" className="text-xs font-medium text-red-700">
              {fieldErrors.city}
            </p>
          )}
        </div>

        {/* 5. الحي */}
        <div className="space-y-1.5">
          <label htmlFor="district" className="block text-sm font-semibold text-[#0F1E19]">
            الحي <span className="text-red-700">*</span>
          </label>
          <input
            id="district"
            name="district"
            type="text"
            required
            value={values.district}
            onChange={(e) => updateField('district', e.target.value)}
            placeholder="مثال: العليا"
            aria-invalid={Boolean(fieldErrors.district)}
            aria-describedby={fieldErrors.district ? 'district-error' : undefined}
            className="min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          {fieldErrors.district && (
            <p id="district-error" className="text-xs font-medium text-red-700">
              {fieldErrors.district}
            </p>
          )}
        </div>

        {/* 6. العنوان أو نطاق تقديم الخدمة */}
        <div className="sm:col-span-2 space-y-1.5">
          <label
            htmlFor="addressOrServiceArea"
            className="block text-sm font-semibold text-[#0F1E19]"
          >
            العنوان أو نطاق تقديم الخدمة <span className="text-red-700">*</span>
          </label>
          <textarea
            id="addressOrServiceArea"
            name="addressOrServiceArea"
            rows={2}
            required
            value={values.addressOrServiceArea}
            onChange={(e) => updateField('addressOrServiceArea', e.target.value)}
            placeholder="مثال: طريق الملك فهد، مبنى 42، بجوار برج الفيصلية"
            aria-invalid={Boolean(fieldErrors.addressOrServiceArea)}
            aria-describedby={
              fieldErrors.addressOrServiceArea
                ? 'addressOrServiceArea-error'
                : 'addressOrServiceArea-hint'
            }
            className="min-h-[84px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm leading-relaxed text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          <p id="addressOrServiceArea-hint" className="text-xs text-[#64756E]">
            {addressHint}
          </p>
          {fieldErrors.addressOrServiceArea && (
            <p id="addressOrServiceArea-error" className="text-xs font-medium text-red-700">
              {fieldErrors.addressOrServiceArea}
            </p>
          )}
        </div>

        {/* 7. رقم الهاتف السعودي */}
        <div className="space-y-1.5">
          <label htmlFor="phone" className="block text-sm font-semibold text-[#0F1E19]">
            رقم الهاتف السعودي <span className="text-red-700">*</span>
          </label>
          <input
            id="phone"
            name="phone"
            type="tel"
            inputMode="tel"
            dir="ltr"
            required
            autoComplete="tel"
            value={values.phone}
            onChange={(e) => updateField('phone', e.target.value)}
            placeholder="+966 50 123 4567"
            aria-invalid={Boolean(fieldErrors.phone)}
            aria-describedby={fieldErrors.phone ? 'phone-error' : 'phone-hint'}
            className="font-mono-tabular min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-left text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          <p id="phone-hint" className="text-xs text-[#64756E]">
            يقبل صيغ <span dir="ltr" className="font-mono-tabular">+9665XXXXXXXX</span> أو{' '}
            <span dir="ltr" className="font-mono-tabular">05XXXXXXXX</span>
          </p>
          {fieldErrors.phone && (
            <p id="phone-error" className="text-xs font-medium text-red-700">
              {fieldErrors.phone}
            </p>
          )}
        </div>

        {/* 8. ساعات العمل */}
        <div className="space-y-1.5">
          <label htmlFor="workingHours" className="block text-sm font-semibold text-[#0F1E19]">
            ساعات العمل <span className="text-red-700">*</span>
          </label>
          <input
            id="workingHours"
            name="workingHours"
            type="text"
            required
            value={values.workingHours}
            onChange={(e) => updateField('workingHours', e.target.value)}
            placeholder="مثال: السبت - الخميس 9:00 ص - 10:00 م"
            aria-invalid={Boolean(fieldErrors.workingHours)}
            aria-describedby={fieldErrors.workingHours ? 'workingHours-error' : undefined}
            className="min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          {fieldErrors.workingHours && (
            <p id="workingHours-error" className="text-xs font-medium text-red-700">
              {fieldErrors.workingHours}
            </p>
          )}
        </div>

        {/* 9. رابط الموقع الإلكتروني (اختياري) */}
        <div className="sm:col-span-2 space-y-1.5">
          <label htmlFor="websiteUrl" className="block text-sm font-semibold text-[#0F1E19]">
            رابط الموقع الإلكتروني (اختياري)
          </label>
          <input
            id="websiteUrl"
            name="websiteUrl"
            type="url"
            inputMode="url"
            dir="ltr"
            value={values.websiteUrl}
            onChange={(e) => updateField('websiteUrl', e.target.value)}
            placeholder="https://example.sa"
            aria-invalid={Boolean(fieldErrors.websiteUrl)}
            aria-describedby={fieldErrors.websiteUrl ? 'websiteUrl-error' : undefined}
            className="font-mono-tabular min-h-[44px] w-full rounded-xl border border-[#CBD5D0] bg-white px-3.5 py-2.5 text-left text-sm text-[#0F1E19] placeholder:text-[#7D8C85] focus:border-[#0F5132] focus:outline-none focus:ring-2 focus:ring-[#0F5132]/15 aria-[invalid=true]:border-red-500"
          />
          {fieldErrors.websiteUrl && (
            <p id="websiteUrl-error" className="text-xs font-medium text-red-700">
              {fieldErrors.websiteUrl}
            </p>
          )}
        </div>
      </div>

      {submitError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50/80 p-3.5 text-sm text-red-900"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <p className="leading-relaxed">{submitError}</p>
        </div>
      )}

      <div className="border-t border-[#EEF2F0] pt-4">
        <button
          type="submit"
          disabled={isSubmitting}
          className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-[#0F5132] px-6 py-3 text-sm font-semibold text-white transition-colors duration-150 hover:bg-[#0B3E26] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0F5132] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-65 whitespace-nowrap"
        >
          {isSubmitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              <span>جارٍ إرسال الطلب...</span>
            </>
          ) : (
            <span>إرسال طلب إنشاء الملف التجاري</span>
          )}
        </button>
      </div>
    </form>
  );
}
