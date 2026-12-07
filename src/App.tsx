import { useState } from 'react';
import Header from './components/Header';
import Dashboard from './components/Dashboard';
import Scanner from './components/Scanner';
import ThreatDatabase from './components/ThreatDatabase';
import Analytics from './components/Analytics';
import BrowserExtension from './components/BrowserExtension';

export type Page = 'dashboard' | 'scanner' | 'threats' | 'analytics' | 'extension';

export default function App() {
  const [page, setPage] = useState<Page>('dashboard');
  const views = {
    dashboard: <Dashboard onNavigate={setPage} />,
    scanner: <Scanner />,
    threats: <ThreatDatabase />,
    analytics: <Analytics />,
    extension: <BrowserExtension />,
  };
  return (
    <div className="app-shell">
      <Header currentPage={page} setCurrentPage={setPage} />
      <main id="main-content" className="main-content">
        {views[page]}
      </main>
    </div>
  );
}
