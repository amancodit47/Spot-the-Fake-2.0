import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, Globe, Loader2, Network, RefreshCw, Search, TrendingUp } from 'lucide-react';
import {
  getPredictiveAnalytics,
  getThreatGraph,
  getThreatIntelligence,
  lookupThreatIndicator,
  type PredictiveAnalytics,
  type ThreatGraph,
} from '../services/gaaiApi';

export default function ThreatIntelligence({ onOpenCache }: { onOpenCache?: () => void }) {
  const [indicator, setIndicator] = useState('');
  const [lookupResult, setLookupResult] = useState<Awaited<ReturnType<typeof lookupThreatIndicator>> | null>(null);
  const [intelData, setIntelData] = useState<Awaited<ReturnType<typeof getThreatIntelligence>> | null>(null);
  const [predictive, setPredictive] = useState<PredictiveAnalytics | null>(null);
  const [graph, setGraph] = useState<ThreatGraph | null>(null);
  const [loading, setLoading] = useState(true);
  const [lookupBusy, setLookupBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setLoading(true);
    Promise.all([getThreatIntelligence(), getPredictiveAnalytics(), getThreatGraph()])
      .then(([intel, pred, g]) => {
        setIntelData(intel);
        setPredictive(pred);
        setGraph(g);
        setError('');
      })
      .catch(e => setError(e instanceof Error ? e.message : 'Threat intelligence unavailable.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function onLookup(event: FormEvent) {
    event.preventDefault();
    if (!indicator.trim()) return;
    setLookupBusy(true);
    setError('');
    try {
      setLookupResult(await lookupThreatIndicator(indicator.trim()));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Indicator lookup failed.');
    } finally {
      setLookupBusy(false);
    }
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">THREAT INTEL &amp; PREDICTIVE ANALYTICS</div>
          <h1>Threat Intelligence &amp; Relationship Graph</h1>
          <p>External threat feed status, IOC lookup, predictive attack trends, and MITRE ATT&amp;CK relationship mapping.</p>
        </div>
        <div className="cache-actions">
          {onOpenCache && <button type="button" className="button secondary" onClick={onOpenCache}>Extension Threat Cache</button>}
          <button type="button" className="button secondary" onClick={refresh} disabled={loading}><RefreshCw size={15} /> Refresh</button>
        </div>
      </div>

      <form className="panel scan-panel" onSubmit={onLookup}>
        <label htmlFor="ioc-lookup">Lookup URL, Domain, or IP Indicator</label>
        <div className="input-row">
          <input id="ioc-lookup" type="text" placeholder="e.g. https://example.com or 203.0.113.10" value={indicator} onChange={e => setIndicator(e.target.value)} />
          <button type="submit" className="button primary" disabled={lookupBusy || !indicator.trim()}>
            {lookupBusy ? <Loader2 className="spin" size={15} /> : <Search size={15} />}
            <span>Check Threat Feeds</span>
          </button>
        </div>
        {lookupResult && (
          <div className="sub-results">
            <strong>Reputation Score: {lookupResult.reputation_score}/100 · Malicious Hits: {lookupResult.malicious_hit_count} {lookupResult.cached ? '(Cached)' : ''}</strong>
            <p className="field-note">Providers queried: {lookupResult.providers_queried.join(', ') || 'Internal IOC Store only (external API keys optional)'}</p>
          </div>
        )}
      </form>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}

      {predictive && (
        <div className="activity-stat-grid">
          <article className="panel activity-stat"><span className="eyebrow">ASSESSMENTS</span><span className="activity-stat-value">{predictive.total_assessments}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">HIGH / CRITICAL</span><span className="activity-stat-value">{predictive.high_or_critical_count}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">TREND FORECAST</span><span className="activity-stat-value">{predictive.forecast.trend_direction.toUpperCase()}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">PROJECTED RISK</span><span className="activity-stat-value">{predictive.forecast.projected_avg_risk_score}</span></article>
        </div>
      )}

      {intelData && (
        <div className="panel">
          <h3><Globe size={15} /> Threat Intelligence Adapters</h3>
          <div className="agent-roster-grid">
            {intelData.providers.map(p => (
              <div key={p.provider_id} className="agent-card">
                <div className="provider-row">
                  <strong>{p.name}</strong>
                  <span className={`status-chip ${p.configured ? 'status-ok' : 'status-muted'}`}>{p.mode === 'local_always_on' ? 'Active (Local)' : p.configured ? 'Configured' : 'Standby'}</span>
                </div>
                <p>{p.purpose}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="result-grid">
        <article className="panel">
          <h3><TrendingUp size={15} /> Predictive Brand &amp; Domain Trends</h3>
          {predictive && predictive.recurring_domains.length > 0 ? (
            <ul className="reason-list">
              {predictive.recurring_domains.map(d => (
                <li key={d.domain}><span className="reason-dot" /><span><strong>{d.domain}</strong> — {d.sightings} sighting(s) [{d.severity}] {d.brands.length ? `· Brands: ${d.brands.join(', ')}` : ''}</span></li>
              ))}
            </ul>
          ) : (
            <p className="muted">Submit multimodal scans to populate recurring domain and brand impersonation trends.</p>
          )}
        </article>

        <article className="panel">
          <h3><Network size={15} /> Threat Relationship Graph ({graph?.node_count ?? 0} nodes · {graph?.edge_count ?? 0} edges)</h3>
          {graph && graph.nodes.length > 0 ? (
            <svg viewBox="0 0 460 220" className="threat-graph-svg" role="img" aria-label="Threat relationship graph">
              {graph.edges.slice(0, 18).map((edge, idx) => {
                const sIdx = graph.nodes.findIndex(n => n.id === edge.source);
                const tIdx = graph.nodes.findIndex(n => n.id === edge.target);
                if (sIdx < 0 || tIdx < 0) return null;
                const sx = 50 + (sIdx % 5) * 90;
                const sy = 40 + Math.floor(sIdx / 5) * 60;
                const tx = 50 + (tIdx % 5) * 90;
                const ty = 40 + Math.floor(tIdx / 5) * 60;
                return <line key={idx} x1={sx} y1={sy} x2={tx} y2={ty} stroke="#94a3b8" strokeWidth="1.4" />;
              })}
              {graph.nodes.slice(0, 15).map((node, idx) => {
                const cx = 50 + (idx % 5) * 90;
                const cy = 40 + Math.floor(idx / 5) * 60;
                const fill = node.kind === 'brand' ? '#b45309' : node.kind === 'incident' ? '#b91c1c' : node.kind === 'mitre' ? '#1d4ed8' : '#0f766e';
                return (
                  <g key={node.id}>
                    <circle cx={cx} cy={cy} r={12} fill={fill} />
                    <text x={cx} y={cy + 23} textAnchor="middle" fontSize="9" fill="#1e293b">{node.label.slice(0, 14)}</text>
                  </g>
                );
              })}
            </svg>
          ) : (
            <p className="muted">Graph nodes and edges appear once threat indicators or incidents are recorded.</p>
          )}
        </article>
      </div>
    </section>
  );
}
