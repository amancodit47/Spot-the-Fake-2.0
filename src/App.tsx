import { useState } from 'react';
import Header from './components/Header';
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

  return (
    <div className="app-shell">
      <Header currentPage={page} setCurrentPage={setPage} />
      <main id="main-content" className="main-content">
        {views[page]}
      </main>
    </div>
  );
}
