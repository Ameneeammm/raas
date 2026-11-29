import { AlertCircle, CheckCircle2, Loader2, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';
import { TestModeBanner } from './TestModeBanner.tsx';

function GoogleMark() {
  return (
    <svg className="h-5 w-5 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
      />
    </svg>
  );
}

const CUSTOMER_JOURNEY_STEPS = [
  {
    number: '01',
    title: 'تسجيل الدخول بحساب Google',
    detail: 'دخول فوري وآمن دون نماذج تسجيل معقدة.',
  },
  {
    number: '02',
    title: 'تزويد بيانات منشأتك',
    detail: 'إدخال اسم النشاط التجاري وموقعه وتفاصيل التواصل في المملكة.',
  },
  {
    number: '03',
    title: 'التجهيز وإتمام التوثيق',
    detail: 'متابعة واضحة لجميع خطوات التحقق المطلوبة من Google.',
  },
  {
    number: '04',
    title: 'استلام الملف المعتمد',
    detail: 'تسليم ملفك التجاري مفعّلاً وجاهزاً لظهور نشاطك للعملاء.',
  },
] as const;

export function LoginScreen() {
  const { signInWithGoogle, isSigningIn, error, clearError } = useAuth();

  return (
    <div className="min-h-screen bg-[#F8FAF9] text-[#0F1E19] flex flex-col">
      <TestModeBanner />
      <header className="w-full border-b border-[#E2E8E5] bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-5 py-4 sm:px-8">
          <span className="font-display text-2xl font-bold tracking-tight text-[#0F5132] whitespace-nowrap shrink-0">
            RaaS
          </span>
          <span className="text-xs font-medium text-[#51635C] whitespace-nowrap shrink-0">
            المملكة العربية السعودية
          </span>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col justify-center px-5 py-8 sm:px-8 lg:py-14">
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-stretch">
          {/* Primary Sign-In Card */}
          <section className="lg:col-span-6 flex flex-col justify-between rounded-2xl border border-[#E2E8E5] bg-white p-6 sm:p-9">
            <div className="space-y-4">
              <p className="text-xs font-semibold text-[#0F5132]">
                بوابة المنشآت التجارية
              </p>

              <h1 className="font-display text-2xl font-bold leading-snug text-[#0F1E19] sm:text-3xl [text-wrap:balance]">
                أنشئ ملفك التجاري الجديد على Google بخطوات واضحة وموثوقة
              </h1>

              <p className="text-sm leading-relaxed text-[#51635C] sm:text-base">
                نساعد المنشآت داخل المملكة العربية السعودية على تأسيس ملفات تجارية جديدة على
                خرائط وبحث Google، واستكمال متطلبات التوثيق الرسمية حتى استلام الملف المعتمد.
              </p>
            </div>

            <div className="mt-8 space-y-4">
              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50/80 p-3.5 text-sm text-red-900"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
                  <div className="flex-1 space-y-1">
                    <p className="leading-relaxed">{error}</p>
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

              <button
                type="button"
                onClick={signInWithGoogle}
                disabled={isSigningIn}
                className="flex min-h-[52px] w-full items-center justify-center gap-3 rounded-xl border border-[#CBD5D0] bg-white px-5 py-3 text-base font-semibold text-[#0F1E19] transition-colors duration-150 hover:border-[#0F5132] hover:bg-[#F3F7F5] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#0F5132] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-65"
              >
                {isSigningIn ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin text-[#0F5132]" aria-hidden="true" />
                    <span className="whitespace-nowrap">جارٍ تسجيل الدخول...</span>
                  </>
                ) : (
                  <>
                    <GoogleMark />
                    <span className="whitespace-nowrap">المتابعة باستخدام Google</span>
                  </>
                )}
              </button>

              <div className="flex items-start gap-2.5 pt-1 text-xs leading-relaxed text-[#51635C]">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#0F5132]" aria-hidden="true" />
                <span>
                  يُستخدم تسجيل الدخول للتحقق من هويتك وإدارة طلبك فقط، دون طلب أي صلاحيات لإدارة
                  ملفاتك التجارية في هذه المرحلة.
                </span>
              </div>
            </div>
          </section>

          {/* Journey Overview Column */}
          <section className="lg:col-span-6 flex flex-col justify-between rounded-2xl border border-[#E2E8E5] bg-[#F2F6F4] p-6 sm:p-9">
            <div className="space-y-6">
              <div className="space-y-1.5">
                <h2 className="font-display text-lg font-bold text-[#0F1E19]">
                  كيف تسير رحلتك في RaaS
                </h2>
                <p className="text-sm text-[#51635C]">
                  مسار منظم يبدأ بتسجيل دخولك وينتهي بتسليم الملف التجاري المعتمد.
                </p>
              </div>

              <ol className="divide-y divide-[#DDE5E1]">
                {CUSTOMER_JOURNEY_STEPS.map((step) => (
                  <li key={step.number} className="flex items-start gap-4 py-3.5 first:pt-0 last:pb-0">
                    <span className="font-mono-tabular mt-0.5 text-sm font-medium text-[#0F5132]">
                      {step.number}
                    </span>
                    <div className="space-y-0.5">
                      <p className="text-sm font-semibold text-[#0F1E19]">{step.title}</p>
                      <p className="text-xs leading-relaxed text-[#51635C]">{step.detail}</p>
                    </div>
                  </li>
                ))}
              </ol>
            </div>

            <div className="mt-6 flex items-center gap-2 border-t border-[#DDE5E1] pt-4 text-xs text-[#51635C]">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#0F5132]" aria-hidden="true" />
              <span>مخصص للمنشآت التجارية العاملة في المملكة العربية السعودية</span>
            </div>
          </section>
        </div>
      </main>

      <footer className="border-t border-[#E2E8E5] bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-5 py-4 text-xs text-[#64756E] sm:px-8">
          <span>RaaS — خدمة تأسيس وتوثيق الملفات التجارية</span>
          <span className="font-mono-tabular">2026</span>
        </div>
      </footer>
    </div>
  );
}
