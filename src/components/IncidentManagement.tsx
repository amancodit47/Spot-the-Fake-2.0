import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Check, Download, FileCheck2, Loader2, RefreshCw, RotateCcw, ShieldCheck, X } from 'lucide-react';
import {
  approveIncidentAction,
  getAuditLogs,
  getIncidentReport,
  getIncidents,
  type SecurityIncident,
} from '../services/gaaiApi';

export default function IncidentManagement() {
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [auditLogs, setAuditLogs] = useState<Array<{ audit_id: string; timestamp: string; actor: string; action: string; target_id: string; outcome: string; entry_hash: string }>>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [reportText, setReportText] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setLoading(true);
    Promise.all([getIncidents(), getAuditLogs()])
      .then(([inc, audit]) => {
        setIncidents(inc.items);
        setAuditLogs(audit.items);
        setChainValid(audit.integrity.valid);
        setError('');
      })
      .catch(e => setError(e instanceof Error ? e.message : 'Incident service unavailable.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function decideAction(incidentId: string, actionId: string, actionType: string, decision: 'approved' | 'rejected' | 'reverted') {
    setError('');
    try {
      await approveIncidentAction({
        incident_id: incidentId,
        action_id: actionId,
        action_type: actionType,
        decision,
        notes: `Operator ${decision} from dashboard`,
      });
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Approval action failed.');
    }
  }

  async function downloadReport(incidentId: string) {
    try {
      const res = await getIncidentReport(incidentId);
      setReportText(res.report_markdown);
      const blob = new Blob([res.report_markdown], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${incidentId}-security-report.md`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not generate report.');
    }
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">CONTROLLED INCIDENT RESPONSE</div>
          <h1>Incident Management &amp; Audit</h1>
          <p>Approval-gated defensive workflows, downloadable security reports, and tamper-evident hash-chained audit logs.</p>
        </div>
        <button type="button" className="button secondary" onClick={refresh} disabled={loading}>
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      <div className="notice info">
        <ShieldCheck size={17} />
        <span>Governance guardrail: high-impact containment requires explicit human approval. Autonomous bank account locks or financial transfers are disabled by policy.</span>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}
      {loading && <div className="notice info"><Loader2 className="spin" size={16} /> Loading incidents and audit trail…</div>}

      {!loading && incidents.length === 0 && (
        <div className="empty-state compact">
          <span className="empty-icon"><FileCheck2 size={22} /></span>
          <h2>No open security incidents</h2>
          <p>High or Critical findings from the Multimodal Lab or Agent Monitor automatically create approval-gated incidents here.</p>
        </div>
      )}

      <div className="result-stack">
        {incidents.map(inc => (
          <article key={inc.incident_id} className="panel">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">{inc.incident_id} · {inc.category} · {inc.status.toUpperCase()}</span>
                <h3>{inc.title}</h3>
              </div>
              <div className="cache-actions">
                <span className={`risk-pill risk-${inc.severity === 'Critical' || inc.severity === 'High' ? 'high' : inc.severity === 'Medium' ? 'medium' : 'low'}`}>{inc.severity}</span>
                <button type="button" className="button secondary" onClick={() => downloadReport(inc.incident_id)}>
                  <Download size={14} /> Report
                </button>
              </div>
            </div>
            <p>{inc.description}</p>
            {inc.recommended_actions.length > 0 && (
              <div className="action-approval-list">
                {inc.recommended_actions.map(act => (
                  <div key={act.action_id} className="action-approval-row">
                    <div>
                      <strong>{act.title}</strong>
                      <p>{act.rationale}</p>
                    </div>
                    <div className="cache-actions">
                      <button type="button" className="button primary" onClick={() => decideAction(inc.incident_id, act.action_id, act.action_type, 'approved')}><Check size={14} /> Approve</button>
                      <button type="button" className="button secondary" onClick={() => decideAction(inc.incident_id, act.action_id, act.action_type, 'rejected')}><X size={14} /> Reject</button>
                      <button type="button" className="button secondary" onClick={() => decideAction(inc.incident_id, act.action_id, act.action_type, 'reverted')}><RotateCcw size={14} /> Revert</button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </article>
        ))}
      </div>

      {reportText && (
        <div className="panel">
          <h3>Generated Security Report Preview</h3>
          <pre className="analyst-answer">{reportText}</pre>
        </div>
      )}

      <div className="section-heading">
        <div>
          <h2>Tamper-Evident Audit Log</h2>
          <p>SHA-256 hash chain integrity: <strong className={chainValid ? 'text-good' : 'text-bad'}>{chainValid ? 'VERIFIED' : 'MISMATCH'}</strong> ({auditLogs.length} entries shown)</p>
        </div>
      </div>
      <div className="panel recent-events">
        <ul className="security-event-list">
          {auditLogs.slice(0, 15).map(log => (
            <li key={log.audit_id} className="security-event-row">
              <span className="event-kind"><ShieldCheck size={15} /></span>
              <div className="security-event-main">
                <strong>{log.action} · {log.target_id}</strong>
                <span>Actor: {log.actor} · Hash: {log.entry_hash.slice(0, 16)}…</span>
              </div>
              <span className="risk-pill">{log.outcome}</span>
              <time>{new Date(log.timestamp).toLocaleString()}</time>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
