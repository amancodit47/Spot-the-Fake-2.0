import { useCallback, useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import Header from './components/Header';
import AuthScreen from './components/AuthScreen';
import Dashboard from './components/Dashboard';
import Scanner from './components/Scanner';
import ThreatDatabase from './components/ThreatDatabase';
import Analytics from './components/Analytics';
import BrowserExtension from './components/BrowserExtension';
import MultimodalAnalysis from './components/MultimodalAnalysis';
import AIAnalyst from './components/AIAnalyst';
import AgentMonitoring from './components/AgentMonitoring';
import FinancialFraud from './components/FinancialFraud';
import IncidentManagement from './components/IncidentManagement';
import ThreatIntelligence from './components/ThreatIntelligence';
import { currentAccount, loginAccount, logoutAccount, refreshAccountSession, registerAccount, type AuthUser } from './services/authApi';

export type Page =
  | 'dashboard'
  | 'scanner'
  | 'multimodal'
  | 'analyst'
  | 'agents'
  | 'fraud'
  | 'incidents'
  | 'intel'
  | 'threats'
  | 'analytics'
  | 'extension';

export default function App() {
  const [page, setPage] = useState<Page>('dashboard');
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState('');

  useEffect(() => {
    let mounted = true;
    currentAccount().then(account => { if (mounted) setUser(account); })
      .catch(error => { if (mounted) setAuthError(error instanceof Error ? error.message : 'Authentication service is unavailable.'); })
      .finally(() => { if (mounted) setAuthLoading(false); });
    return () => { mounted = false; };
  }, []);

  const userId = user?.id;
  useEffect(() => {
    if (!userId) return;
    let mounted = true;
    const timer = window.setInterval(() => {
      refreshAccountSession().then(account => { if (mounted) { setUser(account); setAuthError(''); } })
        .catch(error => {
          if (!mounted) return;
          if (error instanceof Error && error.message.includes('expired')) { setUser(null); setPage('dashboard'); }
          else setAuthError('Could not refresh the account session. Check your connection.');
        });
    }, 4 * 60 * 1000);
    return () => { mounted = false; window.clearInterval(timer); };
  }, [userId]);

  const signIn = useCallback(async (email: string, password: string) => { const account = await loginAccount(email, password); setUser(account); setAuthError(''); setPage('dashboard'); }, []);
  const register = useCallback(async (email: string, password: string, registrationKey: string) => { const account = await registerAccount(email, password, registrationKey); setUser(account); setAuthError(''); setPage('dashboard'); }, []);
  const signOut = useCallback(async () => { await logoutAccount(); setUser(null); setPage('dashboard'); setAuthError(''); }, []);

  if (authLoading) return <main className="auth-loading" role="status"><Loader2 className="spin" size={20} /> Checking account session…</main>;
  if (!user) return <AuthScreen initialError={authError} onLogin={signIn} onRegister={register} />;
  const views: Record<Page, JSX.Element> = {
    dashboard: <Dashboard onNavigate={setPage} />,
    scanner: <Scanner />,
    multimodal: <MultimodalAnalysis onNavigateToAgents={() => setPage('agents')} />,
    analyst: <AIAnalyst />,
    agents: <AgentMonitoring />,
    fraud: <FinancialFraud />,
    incidents: <IncidentManagement />,
    intel: <ThreatIntelligence onOpenCache={() => setPage('threats')} />,
    threats: <ThreatDatabase />,
    analytics: <Analytics />,
    extension: <BrowserExtension />,
  };
  return <div className="app-shell"><Header currentPage={page} setCurrentPage={setPage} userEmail={user.email} onLogout={signOut} /><main id="main-content" className="main-content">{authError && <p className="notice error" role="status">{authError}</p>}{views[page]}</main></div>;
}
