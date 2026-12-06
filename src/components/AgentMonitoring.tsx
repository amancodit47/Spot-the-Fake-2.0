import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Bot, CheckCircle2, Clock3, Loader2, Play, RefreshCw } from 'lucide-react';
import { getAgentCatalog, getAgentExecutions, runAgentInvestigation, type AgentExecutionRecord } from '../services/gaaiApi';

export default function AgentMonitoring() {
  const [catalog, setCatalog] = useState<Array<{ name: string; responsibility: string }>>([]);
  const [executions, setExecutions] = useState<AgentExecutionRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [runningDemo, setRunningDemo] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setLoading(true);
    Promise.all([getAgentCatalog(), getAgentExecutions(15)])
      .then(([cat, execs]) => {
        setCatalog(cat.agents);
        setExecutions(execs.items);
        setError('');
      })
      .catch(e => setError(e instanceof Error ? e.message : 'Agent monitor unavailable.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function launchDemoWorkflow() {
    setRunningDemo(true);
    setError('');
    try {
      await runAgentInvestigation({
        url: 'https://sbi-kyc-verify.example-phish.com/login/update',
        website_text: 'State Bank of India YONO KYC update required. Enter username, password, and OTP.',
        email: {
          sender: 'kyc-notice@unverified-mailer.example',
          reply_to: 'collect@drop.example',
          subject: 'SBI Account Verification Required',
          body: 'Complete KYC immediately at https://sbi-kyc-verify.example-phish.com/login/update',
          authentication_results: 'spf=fail dkim=fail',
        },
        transactions: [
          {
            transaction_id: 'DEMO-TX-91',
            account_ref: 'acct-demo-109',
            amount: 5400,
            timestamp: '2026-12-06T01:45:00Z',
            location: 'Unknown',
            device_id: 'dev-new-9',
            channel: 'upi',
            tx_frequency_1h: 8,
            avg_historical_amount: 60,
            is_new_device: true,
            geo_distance_km: 3800,
            failed_auth_prior: 3,
          },
        ],
        check_threat_intel: false,
      });
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not run agent workflow.');
    } finally {
      setRunningDemo(false);
    }
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">AGENTIC AI ORCHESTRATION</div>
          <h1>Multi-Agent Security Monitor</h1>
          <p>10 specialized agents coordinated by a bounded StateGraph orchestrator with typed state, loop protection, and audit logging.</p>
        </div>
        <div className="cache-actions">
          <button type="button" className="button secondary" onClick={refresh} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
          <button type="button" className="button primary" onClick={launchDemoWorkflow} disabled={runningDemo}>
            {runningDemo ? <Loader2 className="spin" size={15} /> : <Play size={15} />}
            <span>{runningDemo ? 'Running 10 Agents...' : 'Run Banking Phishing Demo'}</span>
          </button>
        </div>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}

      <div className="panel">
        <div className="panel-heading">
          <div><h2>Specialized Agent Roster ({catalog.length})</h2><p>Each agent executes deterministic security tools or bounded synthesis without arbitrary permissions.</p></div>
        </div>
        <div className="agent-roster-grid">
          {catalog.map(agent => (
            <div key={agent.name} className="agent-card">
              <strong><Bot size={14} /> {agent.name}</strong>
              <p>{agent.responsibility}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="section-heading">
        <div><h2>Workflow Execution History</h2><p>Per-agent timing, findings, and generated investigation reports.</p></div>
      </div>

      {loading && <div className="notice info"><Loader2 className="spin" size={16} /> Loading agent execution traces…</div>}
      {!loading && executions.length === 0 && (
        <div className="empty-state compact">
          <span className="empty-icon"><Bot size={22} /></span>
          <h2>No agent investigations recorded yet</h2>
          <p>Click “Run Banking Phishing Demo” or escalate a scan from the Multimodal Lab to inspect the 10-agent trace.</p>
        </div>
      )}

      <div className="result-stack">
        {executions.map(exec => (
          <article key={exec.execution_id} className="panel">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">{exec.execution_id} · {exec.total_duration_ms} ms</span>
                <h3>Risk: {exec.assessment.risk_category} ({exec.assessment.overall_risk_score}/100) {exec.incident_id ? `· Incident ${exec.incident_id}` : ''}</h3>
              </div>
              <span className={`status-chip ${exec.status === 'completed' ? 'status-ok' : 'status-error'}`}>{exec.status}</span>
            </div>
            <ul className="agent-step-list">
              {exec.steps.map((step, i) => (
                <li key={i} className="agent-step-row">
                  <span className="agent-step-name">
                    {step.status === 'completed' ? <CheckCircle2 size={14} /> : <Clock3 size={14} />}
                    <strong>{step.agent_name}</strong>
                  </span>
                  <span className="agent-step-summary">{step.summary}</span>
                  <span className="muted">{step.duration_ms} ms</span>
                </li>
              ))}
            </ul>
            {exec.report_markdown && (
              <details className="mm-details">
                <summary>View ReportingAgent Markdown Brief</summary>
                <pre className="analyst-answer">{exec.report_markdown}</pre>
              </details>
            )}
          </article>
        ))}
      </div>
    </section>
  );
}
