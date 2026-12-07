import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ArrowRight, Bot, Clock3, CreditCard, Database, Layers, Loader2, Shield, ShieldCheck } from 'lucide-react';
import type { Page } from '../App';
import { checkBackend } from '../services/analysisApi';
import { getFraudAnalytics, getPredictiveAnalytics, type PredictiveAnalytics } from '../services/gaaiApi';
import { getRecentSecurityEvents, getSecurityActivity, type SecurityActivity, type SecurityEvent } from '../services/securityEventsApi';

function formatEventTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Date unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function Dashboard({ onNavigate }: { onNavigate: (page: Page) => void }) {
  const [backend, setBackend] = useState<'checking' | 'online' | 'offline'>('checking');
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [activity, setActivity] = useState<SecurityActivity | null>(null);
  const [predictive, setPredictive] = useState<PredictiveAnalytics | null>(null);
  const [fraudCount, setFraudCount] = useState<number>(0);
  const [activityStatus, setActivityStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [activityError, setActivityError] = useState('');

  useEffect(() => {
    let mounted = true;
    const refresh = () => checkBackend().then(ok => { if (mounted) setBackend(ok ? 'online' : 'offline'); });
    refresh();
    const id = window.setInterval(refresh, 30000);
    return () => { mounted = false; window.clearInterval(id); };
  }, []);

  const refreshActivity = useCallback(() => {
    setActivityStatus('loading');
    setActivityError('');
    Promise.all([getRecentSecurityEvents(5), getSecurityActivity(30)])
      .then(([recent, stats]) => { setEvents(recent.items); setActivity(stats); setActivityStatus('ready'); })
      .catch(error => {
        const msg = error instanceof Error ? error.message : 'Activity data is unavailable.';
        if (msg.includes('Sign in') || msg.includes('temporarily unavailable')) {
          setEvents([]);
          setActivity(null);
          setActivityStatus('ready');
          return;
        }
        setActivityError(msg);
        setActivityStatus('error');
      });

    Promise.all([getPredictiveAnalytics(), getFraudAnalytics()])
      .then(([pred, fraud]) => { setPredictive(pred); setFraudCount(fraud.total_fraud_events); })
      .catch(() => { /* v2 telemetry optional if backend is booting */ });
  }, []);

  useEffect(() => {
    refreshActivity();
    window.addEventListener('security-activity-updated', refreshActivity);
    const timer = window.setInterval(refreshActivity, 30000);
    return () => { window.removeEventListener('security-activity-updated', refreshActivity); window.clearInterval(timer); };
  }, [refreshActivity]);

  const activityTotal = activity?.total_events ?? 0;
  const scanCount = activity?.total_scans ?? 0;
  const warningCount = activity?.warnings ?? 0;
  const threatCount = activity?.confirmed_threats ?? 0;
  const allowedCount = activity?.allowed_urls ?? 0;
  const blockCount = activity?.blocked_urls ?? 0;

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">GAAI-MMIS SECURITY OVERVIEW</div>
          <h1>Cybersecurity &amp; Fraud Command Center</h1>
          <p>Multimodal threat intelligence, multi-agent orchestration, financial fraud monitoring, and controlled response.</p>
        </div>
        <div className="cache-actions">
          <button className="button secondary" onClick={() => onNavigate('multimodal')}><Layers size={16} /> Multimodal Lab</button>
          <button className="button primary" onClick={() => onNavigate('scanner')}><Shield size={16} /> Analyze a URL</button>
        </div>
      </div>

      <div className="status-grid">
        <article className="panel status-panel">
          <span className={`status-icon ${backend === 'online' ? 'good' : backend === 'offline' ? 'bad' : ''}`}>
            {backend === 'offline' ? <AlertCircle size={19} /> : <ShieldCheck size={19} />}
          </span>
          <div>
            <span className="eyebrow">FASTAPI GAAI-MMIS ENGINE</span>
            <h2>{backend === 'checking' ? 'Checking connection' : backend === 'online' ? 'Platform online' : 'Backend unavailable'}</h2>
            <p>{backend === 'online' ? 'URL, Multimodal, Agentic AI, RAG, and Financial Fraud APIs are operational.' : backend === 'offline' ? 'Cannot reach the FastAPI health endpoint.' : 'Checking configured backend health endpoint.'}</p>
          </div>
          <span className={`status-chip ${backend === 'online' ? 'status-ok' : backend === 'offline' ? 'status-error' : 'status-muted'}`}>{backend}</span>
        </article>

        <article className="panel status-panel">
          <span className="status-icon neutral"><Bot size={19} /></span>
          <div>
            <span className="eyebrow">AGENTIC &amp; FINANCIAL INTELLIGENCE</span>
            <h2>10 Specialized Agents Active</h2>
            <p>Coordinate URL, Email, Screenshot OCR, Behavioral Log, and Financial Fraud investigations.</p>
            <div className="inline-links">
              <button className="text-button" onClick={() => onNavigate('agents')}>Agent Monitor <ArrowRight size={14} /></button>
              <button className="text-button" onClick={() => onNavigate('fraud')}><CreditCard size={14} /> Fraud Lab <ArrowRight size={14} /></button>
              <button className="text-button" onClick={() => onNavigate('threats')}><Database size={14} /> Threat Cache <ArrowRight size={14} /></button>
            </div>
          </div>
        </article>
      </div>

      {predictive && (
        <>
          <div className="section-heading"><div><h2>GAAI-MMIS Intelligence Totals</h2><p>Multimodal assessments, escalated incidents, and financial fraud detections.</p></div></div>
          <div className="activity-stat-grid">
            <article className="panel activity-stat"><span className="eyebrow">MULTIMODAL SCANS</span><span className="activity-stat-value">{predictive.total_assessments}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">HIGH / CRITICAL</span><span className="activity-stat-value">{predictive.high_or_critical_count}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">OPEN INCIDENTS</span><span className="activity-stat-value">{predictive.total_incidents}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">FRAUD SIGNALS</span><span className="activity-stat-value">{fraudCount}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">RISK TREND</span><span className="activity-stat-value">{predictive.forecast.trend_direction.toUpperCase()}</span></article>
          </div>
        </>
      )}

      <div className="section-heading"><div><h2>Extension &amp; URL Security Activity</h2><p>Persisted account events from the last 30 days.</p></div></div>
      {activityStatus === 'loading' && <div className="notice info" role="status"><Loader2 className="spin" size={17} /> Loading account activity…</div>}
      {activityStatus === 'error' && <div className="notice error" role="alert"><AlertCircle size={17} />{activityError}</div>}
      {activityStatus === 'ready' && (
        <>
          <div className="activity-stat-grid" aria-label="Security activity totals for the last 30 days">
            <article className="panel activity-stat"><span className="eyebrow">ALL EVENTS</span><span className="activity-stat-value" data-testid="activity-total">{activityTotal}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">URL SCANS</span><span className="activity-stat-value">{scanCount}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">CONFIRMED THREATS</span><span className="activity-stat-value">{threatCount}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">WARNINGS</span><span className="activity-stat-value">{warningCount}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">ALLOWED URLS</span><span className="activity-stat-value">{allowedCount}</span></article>
            <article className="panel activity-stat"><span className="eyebrow">BLOCKED URLS</span><span className="activity-stat-value">{blockCount}</span></article>
          </div>
          <div className="panel recent-events">
            <div className="recent-events-heading"><div><h2>Recent events</h2><p>Most recent persisted scans and extension outcomes.</p></div></div>
            {events.length === 0 ? (
              <div className="empty-state compact">
                <span className="empty-icon"><Clock3 size={21} /></span>
                <h2>No recorded security events</h2>
                <p>Authenticated dashboard scans and confirmed extension outcomes will appear here.</p>
              </div>
            ) : (
              <ul className="security-event-list">
                {events.map(event => (
                  <li key={event.event_id} className="security-event-row">
                    <span className={`event-kind event-${event.event_type}`}><ShieldCheck size={16} /></span>
                    <div className="security-event-main">
                      <strong>{event.hostname}</strong>
                      <span>{event.event_type === 'scan' ? 'URL scan' : event.event_type === 'block' ? 'Site blocked' : 'Warning shown'} · {event.source}</span>
                    </div>
                    <span className={`risk-pill risk-${event.risk_level.toLowerCase()}`}>{event.risk_level}</span>
                    <time dateTime={event.timestamp}>{formatEventTime(event.timestamp)}</time>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
