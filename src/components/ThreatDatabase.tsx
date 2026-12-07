import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Database, Loader2, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import {
  clearThreatCache,
  getThreatCache,
  removeThreatCacheEntry,
  type ThreatCacheEntry,
  type ThreatCacheStatus,
  type ThreatCategory,
} from '../services/securityEventsApi';

function formatDate(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Date unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function ThreatDatabase() {
  const [entries, setEntries] = useState<ThreatCacheEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState<ThreatCacheStatus | ''>('');
  const [categoryFilter, setCategoryFilter] = useState<ThreatCategory | ''>('');
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    setState('loading');
    setError('');
    getThreatCache({ page, pageSize: 20, status: statusFilter, category: categoryFilter })
      .then(result => { setEntries(result.items); setTotal(result.total); setState('ready'); })
      .catch(cause => {
        const msg = cause instanceof Error ? cause.message : 'Threat cache is unavailable.';
        if (msg.includes('Sign in') || msg.includes('temporarily unavailable')) {
          setEntries([]);
          setTotal(0);
          setState('ready');
          return;
        }
        setError(msg);
        setState('error');
      });
  }, [categoryFilter, page, statusFilter]);

  useEffect(() => { refresh(); }, [refresh]);

  async function removeEntry(entry: ThreatCacheEntry) {
    setBusy(true);
    setError('');
    try {
      await removeThreatCacheEntry(entry.cache_id);
      if (entries.length === 1 && page > 1) setPage(current => current - 1);
      else refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not remove the cache entry.');
    } finally { setBusy(false); }
  }

  async function clearCache() {
    setBusy(true);
    setError('');
    try {
      await clearThreatCache();
      setPage(1);
      refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not clear the threat cache.');
    } finally { setBusy(false); }
  }

  const pageCount = Math.max(1, Math.ceil(total / 20));

  return <section className="page-wrap">
    <div className="page-heading">
      <div><div className="eyebrow">THREAT INTELLIGENCE</div><h1>Threat cache</h1><p>Minimized, server-verified metadata synchronized from the extension for this account.</p></div>
      <div className="cache-actions">
        <button className="button secondary" type="button" onClick={refresh} disabled={state === 'loading' || busy}><RefreshCw size={16} /> Refresh</button>
        <button className="button secondary" type="button" onClick={clearCache} disabled={!total || busy}>Clear cache</button>
      </div>
    </div>
    <div className="notice info"><ShieldAlert size={18} /><span>Only hostname, category, risk level, and cache timestamps are synchronized. URL paths, query values, fragments, credentials, and browsing content are not sent to this page.</span></div>
    <div className="cache-filters">
      <label>Status
        <select value={statusFilter} onChange={event => { setStatusFilter(event.target.value as ThreatCacheStatus | ''); setPage(1); }}>
          <option value="">All statuses</option><option value="active">Active</option><option value="expired">Expired</option>
        </select>
      </label>
      <label>Category
        <select value={categoryFilter} onChange={event => { setCategoryFilter(event.target.value as ThreatCategory | ''); setPage(1); }}>
          <option value="">All categories</option><option value="phishing">Phishing</option><option value="malicious_domain">Malicious domain</option>
        </select>
      </label>
      <span>{total} matching entries</span>
    </div>
    {error && <div className="notice error" role="alert"><AlertCircle size={17} />{error}</div>}
    {state === 'loading' && <div className="notice info" role="status"><Loader2 className="spin" size={17} /> Loading synchronized threat metadata…</div>}
    {state === 'error' && !error && <div className="notice error" role="alert"><AlertCircle size={17} /> Threat cache could not be loaded.</div>}
    {state === 'ready' && entries.length === 0 && <div className="empty-state"><span className="empty-icon"><Database size={23} /></span><h2>No synchronized threats</h2><p>Sign in to the extension with this account and let it synchronize server-confirmed threat cache entries. No sample records are shown.</p></div>}
    {state === 'ready' && entries.length > 0 && <>
      <section className="panel threat-cache-list" aria-label="Synchronized extension threat cache">
        {entries.map(entry => <article className="threat-cache-row" key={entry.cache_id}>
          <span className="event-kind event-block"><ShieldAlert size={17} /></span>
          <div className="threat-cache-main"><strong>{entry.hostname}</strong><span>{entry.category === 'phishing' ? 'Phishing' : 'Malicious domain'} · {entry.kind === 'domain' ? 'Domain entry' : 'URL entry'}</span><small>Added {formatDate(entry.created_at)} · Expires {formatDate(entry.expires_at)}</small></div>
          <span className={`risk-pill risk-${entry.risk_level.toLowerCase()}`}>{entry.risk_level}</span>
          <span className={`cache-status cache-${entry.status}`}>{entry.status}</span>
          <button className="icon-button" type="button" aria-label={`Remove ${entry.hostname} from synchronized cache`} onClick={() => removeEntry(entry)} disabled={busy}><Trash2 size={16} /></button>
        </article>)}
      </section>
      <div className="event-pagination"><span>{total} synchronized entries</span><div><button className="button secondary" type="button" onClick={() => setPage(current => Math.max(1, current - 1))} disabled={page <= 1}>Previous</button><span>Page {page} of {pageCount}</span><button className="button secondary" type="button" onClick={() => setPage(current => Math.min(pageCount, current + 1))} disabled={page >= pageCount}>Next</button></div></div>
    </>}
  </section>;
}
