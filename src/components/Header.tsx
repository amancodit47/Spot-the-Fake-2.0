import {
  BarChart3,
  Bot,
  CreditCard,
  Database,
  Globe,
  Layers,
  LayoutDashboard,
  MessageSquareCode,
  Puzzle,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { Page } from '../App';

export default function Header({ currentPage, setCurrentPage, userEmail, onLogout }: { currentPage: Page; setCurrentPage: (page: Page) => void; userEmail: string; onLogout: () => void }) {
  const items: { id: Page; label: string; Icon: typeof Shield }[] = [
    { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard },
    { id: 'scanner', label: 'URL scan', Icon: Search },
    { id: 'multimodal', label: 'Multimodal', Icon: Layers },
    { id: 'analyst', label: 'AI Analyst', Icon: MessageSquareCode },
    { id: 'agents', label: 'Agents', Icon: Bot },
    { id: 'fraud', label: 'Financial Fraud', Icon: CreditCard },
    { id: 'incidents', label: 'Incidents', Icon: ShieldAlert },
    { id: 'intel', label: 'Threat Intel', Icon: Globe },
    { id: 'threats', label: 'Cache', Icon: Database },
    { id: 'analytics', label: 'Activity', Icon: BarChart3 },
    { id: 'extension', label: 'Extension', Icon: Puzzle },
  ];
  return (
    <header className="topbar">
      <a className="brand" href="#main-content" onClick={(event) => { event.preventDefault(); setCurrentPage('dashboard'); }}>
        <span className="brand-mark"><Shield size={20} /></span>
        <span><strong>Spot the Fake 2.0</strong><small>GAAI-MMIS Platform</small></span>
      </a>
      <nav className="primary-nav" aria-label="Main navigation">
        {items.map(({ id, label, Icon }) => (
          <button key={id} type="button" aria-current={currentPage === id ? 'page' : undefined} className={`nav-item ${currentPage === id ? 'selected' : ''}`} onClick={() => setCurrentPage(id)}>
            <Icon size={15} aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </nav>
      <div className="account-controls">
        <span title={userEmail}>{userEmail}</span>
        <button type="button" className="button secondary" onClick={onLogout}>Sign out</button>
      </div>
    </header>
  );
}
