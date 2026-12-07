import { BarChart3, Database, LayoutDashboard, Puzzle, Search, Shield } from 'lucide-react';
import type { Page } from '../App';

export default function Header({ currentPage, setCurrentPage }: { currentPage: Page; setCurrentPage: (page: Page) => void }) {
  const items: { id: Page; label: string; Icon: typeof Shield }[] = [
    { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard },
    { id: 'scanner', label: 'URL analysis', Icon: Search },
    { id: 'threats', label: 'Threat cache', Icon: Database },
    { id: 'analytics', label: 'Activity', Icon: BarChart3 },
    { id: 'extension', label: 'Extension', Icon: Puzzle },
  ];
  return (
    <header className="topbar">
      <a className="brand" href="#main-content" onClick={(event) => { event.preventDefault(); setCurrentPage('dashboard'); }}>
        <span className="brand-mark"><Shield size={20} /></span>
        <span><strong>Spot the Fake</strong><small>Browser security</small></span>
      </a>
      <nav className="primary-nav" aria-label="Main navigation">
        {items.map(({ id, label, Icon }) => (
          <button key={id} type="button" aria-current={currentPage === id ? 'page' : undefined} className={`nav-item ${currentPage === id ? 'selected' : ''}`} onClick={() => setCurrentPage(id)}>
            <Icon size={17} aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </nav>
    </header>
  );
}
