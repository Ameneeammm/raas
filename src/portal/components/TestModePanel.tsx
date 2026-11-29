import { AlertTriangle, CheckCircle2, CopyCheck, FlaskConical, Loader2, RotateCcw, Search } from 'lucide-react';
import { useState } from 'react';
import { useAuth } from '../context/AuthContext.tsx';

export function TestModePanel() {
  const {
    customer,
    testMode,
    activeRequest,
    lastTestTrace,
    testRetrieveActiveRequest,
    testRetrieveRequestById,
    testDuplicateSubmission,
    testCancelRequest,
  } = useAuth();
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  if (!import.meta.env.DEV || !testMode.enabled) {
    return null;
  }

  async function runAction(actionName: string, fn: () => Promise<unknown>) {
    setActionError(null);
    setBusyAction(actionName);
    try {
      await fn();
    } catch (err) {
      setActionError(
        err instanceof Error && err.message
          ? err.message
          : 'تعذر تنفيذ إجراء الاختبار.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <section
      aria-label="أدوات وضع الاختبار"
      className="rounded-2xl border-2 border-dashed border-amber-300 bg-amber-50/70 p-5 sm:p-6 space-y-4"
    >
      <div className="flex flex-col gap-2 border-b border-amber-200 pb-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2 text-amber-950">
          <FlaskConical className="h-5 w-5 shrink-0 text-amber-700" aria-hidden="true" />
          <div>
            <h2 className="font-display text-base font-bold">
              لوحة فحص وضع الاختبار — بيانات تجريبية
            </h2>
            <p className="text-xs text-amber-900">
              جميع الطلبات هنا تُحفظ وتُسترجع فعلياً عبر API وقاعدة بيانات التطوير فقط، ولا تمس
              قاعدة الإنتاج أو العملاء الحقيقيين.
            </p>
          </div>
        </div>
        <span className="font-mono-tabular self-start rounded-lg border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-amber-900 sm:self-center">
          {customer ? `Customer #${customer.id} · ` : ''}
          {activeRequest ? `Saved ID #${activeRequest.id} · ${activeRequest.status}` : 'لا يوجد طلب نشط'}
        </span>
      </div>

      <div className="flex flex-wrap gap-2.5">
        <button
          type="button"
          disabled={busyAction !== null}
          onClick={() => runAction('active', testRetrieveActiveRequest)}
          className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-amber-300 bg-white px-3.5 py-2 text-xs font-semibold text-amber-950 transition-colors hover:bg-amber-100/70 disabled:opacity-60"
        >
          {busyAction === 'active' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Search className="h-3.5 w-3.5 text-amber-700" aria-hidden="true" />
          )}
          <span>استرجاع الطلب النشط (GET active)</span>
        </button>

        {activeRequest && (
          <>
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => runAction('byId', () => testRetrieveRequestById(activeRequest.id))}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-amber-300 bg-white px-3.5 py-2 text-xs font-semibold text-amber-950 transition-colors hover:bg-amber-100/70 disabled:opacity-60"
            >
              {busyAction === 'byId' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5 text-[#0F5132]" aria-hidden="true" />
              )}
              <span>استرجاع الطلب #{activeRequest.id}</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => runAction('duplicate', testDuplicateSubmission)}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-amber-400 bg-amber-100 px-3.5 py-2 text-xs font-semibold text-amber-950 transition-colors hover:bg-amber-200/80 disabled:opacity-60"
            >
              {busyAction === 'duplicate' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CopyCheck className="h-3.5 w-3.5 text-amber-800" aria-hidden="true" />
              )}
              <span>اختبار منع التكرار (HTTP 409)</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => runAction('cancel', () => testCancelRequest(activeRequest.id))}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-red-200 bg-white px-3.5 py-2 text-xs font-semibold text-red-900 transition-colors hover:bg-red-50 disabled:opacity-60"
            >
              {busyAction === 'cancel' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5 text-red-700" aria-hidden="true" />
              )}
              <span>إلغاء الطلب التجريبي لإعادة الاختبار</span>
            </button>
          </>
        )}
      </div>

      {actionError && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{actionError}</span>
        </div>
      )}

      {lastTestTrace && (
        <div className="space-y-2 rounded-xl border border-amber-200 bg-white p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-[#0F1E19]">
              الاستجابة الفعلية من الخادم (Real API Response)
            </span>
            <div className="flex items-center gap-2 font-mono-tabular" dir="ltr">
              <span
                className={`rounded px-2 py-0.5 text-[11px] font-bold ${
                  lastTestTrace.ok
                    ? 'bg-emerald-50 text-[#0F5132] border border-emerald-200'
                    : lastTestTrace.httpStatus === 409
                      ? 'bg-amber-100 text-amber-950 border border-amber-300'
                      : 'bg-red-50 text-red-800 border border-red-200'
                }`}
              >
                HTTP {lastTestTrace.httpStatus}
              </span>
              <span className="text-[11px] text-[#51635C]">
                {lastTestTrace.method} {lastTestTrace.endpoint}
              </span>
            </div>
          </div>

          <pre
            dir="ltr"
            className="max-h-60 overflow-auto rounded-lg bg-[#0F1E19] p-3 text-left font-mono text-[11px] leading-relaxed text-[#E2EFE8]"
          >
            {JSON.stringify(lastTestTrace.body, null, 2)}
          </pre>
        </div>
      )}
    </section>
  );
}
