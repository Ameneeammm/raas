import { AlertCircle, CheckCircle2, Clock, FlaskConical, LogOut, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import {
  BUSINESS_TYPE_LABELS,
  type ProfileRequestSummary,
  type RequestStatus,
} from '../../shared/contracts.ts';
import { useAuth } from '../context/AuthContext.tsx';
import { BusinessRequestForm } from './BusinessRequestForm.tsx';
import { TestModeBanner } from './TestModeBanner.tsx';
import { TestModePanel } from './TestModePanel.tsx';

const REQUEST_STATUS_LABELS: Record<RequestStatus, string> = {
  draft: 'مسودة قيد الإعداد',
  submitted: 'تم استلام الطلب',
  in_preparation: 'قيد التجهيز والمراجعة',
  verification_pending: 'بانتظار إتمام التوثيق',
  approved: 'تم اعتماد الملف التجاري',
  cancelled: 'طلب ملغى',
};

const CUSTOMER_STAGES = [
  {
    code: '01',
    title: 'بيانات النشاط',
    description: 'تزويد بيانات المنشأة التجارية وموقعها وساعات عملها.',
  },
  {
    code: '02',
    title: 'تجهيز الملف واعتماده',
    description: 'مراجعة البيانات وتجهيز الملف التجاري واستيفاء التوثيق.',
  },
  {
    code: '03',
    title: 'استلام الملف',
    description: 'تسليم الملف التجاري مفعّلاً وجاهزاً للظهور للعملاء.',
  },
] as const;

function getCompletedStageCount(activeRequest: ProfileRequestSummary | null): number {
  if (!activeRequest) return 0;
  switch (activeRequest.status) {
    case 'submitted':
    case 'in_preparation':
    case 'verification_pending':
      return 1;
    case 'approved':
      return 3;
    default:
      return 0;
  }
}

function getCurrentStageIndex(activeRequest: ProfileRequestSummary | null): number {
  if (!activeRequest) return 0;
  switch (activeRequest.status) {
    case 'submitted':
    case 'in_preparation':
    case 'verification_pending':
      return 1;
    case 'approved':
      return 2;
    default:
      return 0;
  }
}

function formatArabicDate(isoDate: string): string {
  const parsed = new Date(isoDate);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  return new Intl.DateTimeFormat('ar-SA', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  }).format(parsed);
}

export function PortalShell() {
  const {
    customer,
    activeRequest,
    isNewCustomer,
    error,
    clearError,
    testMode,
    logout,
    refreshSession,
    submitBusinessRequest,
  } = useAuth();
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [justSubmitted, setJustSubmitted] = useState(false);

  if (!customer) {
    return null;
  }

  const isDevTestMode = import.meta.env.DEV && testMode.enabled;

  const displayName = customer.displayName?.trim() || customer.email;
  const completedStages = getCompletedStageCount(activeRequest);
  const currentStageIdx = getCurrentStageIndex(activeRequest);

  async function handleLogout() {
    setIsLoggingOut(true);
    try {
      await logout();
    } finally {
      setIsLoggingOut(false);
    }
  }

  async function handleRefresh() {
    setIsRefreshing(true);
    try {
      await refreshSession();
    } finally {
      setIsRefreshing(false);
    }
  }

  const businessTypeLabel = activeRequest?.businessType
    ? BUSINESS_TYPE_LABELS[activeRequest.businessType]
    : null;

  return (
    <div className="min-h-screen bg-[#F8FAF9] text-[#0F1E19] flex flex-col">
      <TestModeBanner />
      {/* Three-zone minimal top bar */}
      <header className="sticky top-0 z-30 border-b border-[#E2E8E5] bg-white/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-5 py-3 sm:px-8">
          <div className="flex items-center min-w-0">
            <span className="font-display text-xl font-bold tracking-tight text-[#0F5132] whitespace-nowrap shrink-0">
              RaaS
            </span>
          </div>

          <div className="hidden sm:flex items-center gap-2 text-xs text-[#51635C] truncate">
            <span className="truncate font-medium text-[#0F1E19]">{displayName}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono-tabular truncate" dir="ltr">
              {customer.email}
            </span>
          </div>

          <button
            type="button"
            onClick={handleLogout}
            disabled={isLoggingOut}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-[#E2E8E5] bg-white px-3.5 py-2 text-xs font-semibold text-[#0F1E19] transition-colors hover:border-[#CBD5D0] hover:bg-[#F3F7F5] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0F5132] disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <LogOut className="h-3.5 w-3.5 text-[#51635C]" aria-hidden="true" />
            <span>{isLoggingOut ? 'جارٍ الخروج...' : 'تسجيل الخروج'}</span>
          </button>
        </div>
      </header>

      <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 sm:px-8 sm:py-10">
        <div className="space-y-6">
          {/* Welcome / Account Header */}
          <section className="rounded-2xl border border-[#E2E8E5] bg-white p-5 sm:p-8">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-[#0F5132]">
                  {isNewCustomer ? 'تم إنشاء حسابك بنجاح' : 'مرحباً بعودتك'}
                </p>
                <h1 className="font-display text-xl font-bold text-[#0F1E19] sm:text-2xl">
                  أهلاً بك، {displayName}
                </h1>
                <p className="text-sm text-[#51635C]">
                  {activeRequest
                    ? 'يمكنك متابعة حالة طلب ملفك التجاري ومراجعة بيانات المنشأة المسجلة.'
                    : 'أكمل بيانات منشأتك أدناه لتقديم طلب إنشاء وتوثيق ملفك التجاري على Google.'}
                </p>
              </div>

              <button
                type="button"
                onClick={handleRefresh}
                disabled={isRefreshing}
                className="inline-flex min-h-[44px] items-center justify-center gap-2 self-start rounded-xl border border-[#E2E8E5] bg-[#F8FAF9] px-4 py-2 text-xs font-semibold text-[#0F1E19] transition-colors hover:bg-[#EFF4F1] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0F5132] disabled:opacity-60 whitespace-nowrap shrink-0 sm:self-center"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 text-[#0F5132] ${isRefreshing ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>تحديث حالة الطلب</span>
              </button>
            </div>
          </section>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50/80 p-4 sm:p-5 text-sm text-red-900"
            >
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-700" aria-hidden="true" />
              <div className="flex-1 space-y-1">
                <p className="font-medium leading-relaxed">{error}</p>
                <button
                  type="button"
                  onClick={clearError}
                  className="text-xs font-medium text-red-800 underline underline-offset-4 hover:text-red-950"
                >
                  إخفاء التنبيه
                </button>
              </div>
            </div>
          )}

          {justSubmitted && activeRequest && (
            <div
              role="status"
              className="flex items-start gap-3 rounded-2xl border border-[#B7DBC7] bg-[#EFF7F2] p-4 sm:p-5 text-sm text-[#0F3D26]"
            >
              <CheckCircle2
                className="mt-0.5 h-5 w-5 shrink-0 text-[#0F5132]"
                aria-hidden="true"
              />
              <div className="space-y-1">
                <p className="font-semibold">تم استلام طلبك بنجاح</p>
                <p className="text-xs leading-relaxed text-[#25543D]">
                  تم حفظ بيانات منشأتك للمراجعة والتجهيز. يمكنك متابعة تقدم الطلب عبر هذه الصفحة.
                </p>
              </div>
            </div>
          )}

          {/* Main Workspace Grid: Form or Active Request + Three Customer Stages */}
          <section className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start">
            <div className="lg:col-span-8 rounded-2xl border border-[#E2E8E5] bg-white p-5 sm:p-8">
              {activeRequest ? (
                <div className="space-y-6">
                  <div className="flex flex-col gap-2 border-b border-[#EEF2F0] pb-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Clock className="h-5 w-5 text-[#0F5132] shrink-0" aria-hidden="true" />
                      <h2 className="font-display text-lg font-bold text-[#0F1E19]">
                        تفاصيل طلبك النشط
                      </h2>
                      {isDevTestMode && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-950">
                          <FlaskConical className="h-3 w-3 text-amber-700" aria-hidden="true" />
                          <span>بيانات اختبارية — بيئة التطوير</span>
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#51635C]">
                      <span className="font-mono-tabular font-medium">
                        رقم الطلب #{activeRequest.id}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-semibold text-[#0F5132]">
                        {REQUEST_STATUS_LABELS[activeRequest.status]}
                      </span>
                    </div>
                  </div>

                  <dl className="grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2">
                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">اسم النشاط التجاري</dt>
                      <dd className="text-sm font-semibold text-[#0F1E19]">
                        {activeRequest.businessName || 'غير محدد'}
                      </dd>
                    </div>

                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">فئة النشاط التجاري</dt>
                      <dd className="text-sm font-semibold text-[#0F1E19]">
                        {activeRequest.businessCategory || 'غير محدد'}
                      </dd>
                    </div>

                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">نوع النشاط</dt>
                      <dd className="text-sm font-medium text-[#0F1E19]">
                        {businessTypeLabel || 'غير محدد'}
                      </dd>
                    </div>

                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">رقم الهاتف السعودي</dt>
                      <dd className="font-mono-tabular text-sm font-medium text-[#0F1E19]" dir="ltr">
                        <span className="inline-block text-right">
                          {activeRequest.phone || 'غير محدد'}
                        </span>
                      </dd>
                    </div>

                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">المدينة والحي</dt>
                      <dd className="text-sm font-medium text-[#0F1E19]">
                        {[activeRequest.city, activeRequest.district].filter(Boolean).join(' · ') ||
                          'غير محدد'}
                      </dd>
                    </div>

                    <div className="space-y-1">
                      <dt className="text-xs text-[#64756E]">ساعات العمل</dt>
                      <dd className="text-sm font-medium text-[#0F1E19]">
                        {activeRequest.workingHours || 'غير محدد'}
                      </dd>
                    </div>

                    <div className="sm:col-span-2 space-y-1">
                      <dt className="text-xs text-[#64756E]">العنوان أو نطاق تقديم الخدمة</dt>
                      <dd className="text-sm leading-relaxed text-[#0F1E19]">
                        {activeRequest.addressOrServiceArea || 'غير محدد'}
                      </dd>
                    </div>

                    {activeRequest.websiteUrl && (
                      <div className="sm:col-span-2 space-y-1">
                        <dt className="text-xs text-[#64756E]">الموقع الإلكتروني</dt>
                        <dd className="font-mono-tabular text-sm text-[#0F5132] break-all" dir="ltr">
                          {activeRequest.websiteUrl}
                        </dd>
                      </div>
                    )}
                  </dl>

                  <div className="border-t border-[#EEF2F0] pt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[#64756E]">
                    <span>الحالة الحالية: {REQUEST_STATUS_LABELS[activeRequest.status]}</span>
                    {activeRequest.createdAt && (
                      <span>تاريخ التقديم: {formatArabicDate(activeRequest.createdAt)}</span>
                    )}
                  </div>
                </div>
              ) : (
                <BusinessRequestForm
                  onSubmitRequest={submitBusinessRequest}
                  onSubmittedSuccess={() => setJustSubmitted(true)}
                  isTestMode={isDevTestMode}
                />
              )}
            </div>

            {/* Three Customer Stages */}
            <aside className="lg:col-span-4 rounded-2xl border border-[#E2E8E5] bg-[#F2F6F4] p-5 sm:p-7 space-y-5">
              <div className="space-y-1">
                <h2 className="font-display text-base font-bold text-[#0F1E19]">
                  مراحل طلبك في RaaS
                </h2>
                <p className="text-xs leading-relaxed text-[#51635C]">
                  مسار واضح من تقديم البيانات حتى استلام ملفك التجاري المعتمد.
                </p>
              </div>

              <ol className="divide-y divide-[#DDE5E1]">
                {CUSTOMER_STAGES.map((stage, idx) => {
                  const isCompleted = idx < completedStages;
                  const isCurrent = idx === currentStageIdx;

                  return (
                    <li
                      key={stage.code}
                      className="flex items-start gap-3 py-3.5 first:pt-0 last:pb-0"
                    >
                      <span
                        className={`font-mono-tabular mt-0.5 text-xs font-semibold ${
                          isCompleted || isCurrent ? 'text-[#0F5132]' : 'text-[#7D8C85]'
                        }`}
                      >
                        {stage.code}
                      </span>
                      <div className="flex-1 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <p
                            className={`text-sm font-semibold ${
                              isCompleted || isCurrent ? 'text-[#0F1E19]' : 'text-[#51635C]'
                            }`}
                          >
                            {stage.title}
                          </p>
                          {isCompleted ? (
                            <span className="inline-flex items-center gap-1 text-xs font-medium text-[#0F5132]">
                              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>مكتملة</span>
                            </span>
                          ) : isCurrent ? (
                            <span className="text-xs font-medium text-[#0F5132]">المرحلة الحالية</span>
                          ) : null}
                        </div>
                        <p className="text-xs leading-relaxed text-[#51635C]">{stage.description}</p>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </aside>
          </section>

          {isDevTestMode && <TestModePanel />}
        </div>
      </main>

      <footer className="border-t border-[#E2E8E5] bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-5 py-4 text-xs text-[#64756E] sm:px-8">
          <span>RaaS — بوابة العملاء</span>
          <span className="font-mono-tabular" dir="ltr">
            {customer.email}
          </span>
        </div>
      </footer>
    </div>
  );
}
