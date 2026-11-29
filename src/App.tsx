import { Loader2 } from 'lucide-react';
import { LoginScreen } from './portal/components/LoginScreen.tsx';
import { PortalShell } from './portal/components/PortalShell.tsx';
import { AuthProvider, useAuth } from './portal/context/AuthContext.tsx';

function PortalRouter() {
  const { customer, isInitializing } = useAuth();

  if (isInitializing) {
    return (
      <div className="min-h-screen bg-[#F8FAF9] flex flex-col items-center justify-center gap-3 px-6 text-center">
        <span className="font-display text-2xl font-bold tracking-tight text-[#0F5132]">
          RaaS
        </span>
        <div className="flex items-center gap-2 text-sm text-[#51635C]">
          <Loader2 className="h-4 w-4 animate-spin text-[#0F5132]" aria-hidden="true" />
          <span>جارٍ التحقق من الجلسة...</span>
        </div>
      </div>
    );
  }

  return customer ? <PortalShell /> : <LoginScreen />;
}

export default function App() {
  return (
    <AuthProvider>
      <PortalRouter />
    </AuthProvider>
  );
}
