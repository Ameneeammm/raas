import { FlaskConical } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

export function TestModeBanner() {
  const { testMode } = useAuth();

  if (!import.meta.env.DEV || !testMode.enabled) {
    return null;
  }

  return (
    <div
      role="region"
      aria-label="تنبيه وضع الاختبار"
      className="border-b border-amber-300 bg-amber-50 text-amber-950"
    >
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-2 px-5 py-2.5 text-xs sm:px-8 sm:text-sm">
        <div className="flex items-center gap-2 font-bold">
          <FlaskConical className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>{testMode.bannerText || 'وضع الاختبار — البيانات تجريبية'}</span>
        </div>
        <span className="font-mono-tabular text-[11px] font-medium text-amber-900" dir="ltr">
          DEV ONLY · {testMode.databaseName || 'cloud_sql_development_database'}
        </span>
      </div>
    </div>
  );
}
