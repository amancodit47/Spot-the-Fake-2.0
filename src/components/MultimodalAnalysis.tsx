import { useState, type ChangeEvent, type FormEvent } from 'react';
import { AlertCircle, Bot, FileText, Image as ImageIcon, Layers, Loader2, Mail, MessageSquare, ShieldAlert, ShieldCheck } from 'lucide-react';
import { runAgentInvestigation, runMultimodalAnalysis, type MultimodalResponse } from '../services/gaaiApi';

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Could not read the selected file.'));
    reader.readAsDataURL(file);
  });
}

export default function MultimodalAnalysis({ onNavigateToAgents }: { onNavigateToAgents?: () => void }) {
  const [url, setUrl] = useState('');
  const [websiteText, setWebsiteText] = useState('');
  const [emailSender, setEmailSender] = useState('');
  const [emailReplyTo, setEmailReplyTo] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailBody, setEmailBody] = useState('');
  const [emailAuth, setEmailAuth] = useState('');
  const [smsText, setSmsText] = useState('');
  const [imageBase64, setImageBase64] = useState('');
  const [imageName, setImageName] = useState('');
  const [ocrOverride, setOcrOverride] = useState('');
  const [logsJson, setLogsJson] = useState('');
  const [docFilename, setDocFilename] = useState('');
  const [docText, setDocText] = useState('');
  const [loading, setLoading] = useState(false);
  const [agentBusy, setAgentBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<MultimodalResponse | null>(null);
  const [agentBanner, setAgentBanner] = useState('');

  async function handleImageUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setError('Screenshot size must be at most 5 MB.');
      return;
    }
    setError('');
    setImageName(file.name);
    setImageBase64(await readFileAsBase64(file));
  }

  function buildPayload(): Record<string, unknown> {
    const payload: Record<string, unknown> = { check_threat_intel: true, automation_mode: 'approval_based' };
    if (url.trim()) payload.url = url.trim();
    if (websiteText.trim()) payload.website_text = websiteText.trim();
    if (emailBody.trim()) {
      payload.email = {
        sender: emailSender.trim(),
        reply_to: emailReplyTo.trim(),
        subject: emailSubject.trim(),
        body: emailBody.trim(),
        authentication_results: emailAuth.trim(),
      };
    }
    if (smsText.trim()) payload.sms = { sender: 'SMS', message: smsText.trim() };
    if (imageBase64) {
      payload.image = {
        image_base64: imageBase64,
        ...(url.trim() ? { claimed_url: url.trim() } : {}),
        ...(ocrOverride.trim() ? { ocr_text_override: ocrOverride.trim() } : {}),
      };
    }
    if (logsJson.trim()) {
      try {
        const parsed = JSON.parse(logsJson);
        if (Array.isArray(parsed)) payload.logs = parsed;
      } catch {
        throw new Error('Security logs must be a valid JSON array.');
      }
    }
    if (docText.trim()) {
      payload.document = { filename: docFilename.trim() || 'submitted.txt', text_content: docText.trim() };
    }
    return payload;
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError('');
    setAgentBanner('');
    setLoading(true);
    try {
      const payload = buildPayload();
      const res = await runMultimodalAnalysis(payload);
      setResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Multimodal analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleAgentInvestigation() {
    setError('');
    setAgentBusy(true);
    try {
      const payload = buildPayload();
      const exec = await runAgentInvestigation(payload);
      setAgentBanner(`Multi-agent investigation ${exec.execution_id} finished in ${exec.total_duration_ms} ms.${exec.incident_id ? ` Opened incident ${exec.incident_id}.` : ''}`);
      if (onNavigateToAgents) {
        // Keep user informed with option to jump to Agent Monitor
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Agent investigation failed.');
    } finally {
      setAgentBusy(false);
    }
  }

  function loadBankingPhishDemo() {
    setUrl('https://chase-verify-portal.example/secure/login/verify');
    setWebsiteText('Chase Bank Security Alert: Your checking account has been temporarily locked. Enter your password and OTP immediately to verify identity.');
    setEmailSender('security-alerts@mailer-unknown.example');
    setEmailReplyTo('collect@phish-drop.example');
    setEmailSubject('Urgent: Chase Online Access Suspended');
    setEmailBody('Dear customer, unusual sign-in detected. Verify immediately at https://chase-verify-portal.example/secure/login/verify');
    setEmailAuth('spf=fail dkim=fail dmarc=fail');
    setOcrOverride('Chase Bank Sign In Username Password Verify Account');
    setSmsText('');
    setLogsJson(JSON.stringify([
      { timestamp: '2026-12-06T02:01:00Z', user_id: 'cust-4821', ip_address: '203.0.113.10', country: 'IN', device_id: 'dev-1', status: 'failed' },
      { timestamp: '2026-12-06T02:02:00Z', user_id: 'cust-4821', ip_address: '203.0.113.11', country: 'RU', device_id: 'dev-1', status: 'failed' },
      { timestamp: '2026-12-06T02:03:00Z', user_id: 'cust-4821', ip_address: '203.0.113.12', country: 'BR', device_id: 'dev-1', status: 'failed' },
      { timestamp: '2026-12-06T02:04:00Z', user_id: 'cust-4821', ip_address: '203.0.113.13', country: 'NG', device_id: 'dev-1', status: 'failed' },
      { timestamp: '2026-12-06T02:05:00Z', user_id: 'cust-4821', ip_address: '203.0.113.14', country: 'US', device_id: 'dev-1', status: 'failed' },
      { timestamp: '2026-12-06T02:06:00Z', user_id: 'cust-4821', ip_address: '198.51.100.7', country: 'US', device_id: 'dev-unseen', status: 'success' },
    ], null, 2));
    setError('');
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">GAAI-MMIS MULTIMODAL ENGINE</div>
          <h1>Multimodal Threat Detection Lab</h1>
          <p>Correlate URLs, website text, portal screenshots (OpenCV + OCR), emails, SMS, logs, and documents through the explainable Risk Engine.</p>
        </div>
        <button type="button" className="button secondary" onClick={loadBankingPhishDemo}>Load banking phish demo</button>
      </div>

      <form className="panel" onSubmit={handleSubmit}>
        <div className="mm-grid">
          <div className="mm-field">
            <label htmlFor="mm-url"><Layers size={14} /> Target URL</label>
            <input id="mm-url" type="text" placeholder="https://example.com/login" value={url} onChange={e => setUrl(e.target.value)} />
          </div>
          <div className="mm-field">
            <label htmlFor="mm-sms"><MessageSquare size={14} /> SMS / UPI Scam Message</label>
            <input id="mm-sms" type="text" placeholder="Enter UPI PIN to receive Rs 2500 refund..." value={smsText} onChange={e => setSmsText(e.target.value)} />
          </div>
          <div className="mm-field">
            <label htmlFor="mm-webtext">Website Text / DOM Snippet</label>
            <textarea id="mm-webtext" rows={3} placeholder="Paste suspicious page text or login prompt..." value={websiteText} onChange={e => setWebsiteText(e.target.value)} />
          </div>
          <div className="mm-field">
            <label htmlFor="mm-img"><ImageIcon size={14} /> Website Screenshot (PNG / JPEG / WebP, max 5MB)</label>
            <input id="mm-img" type="file" accept="image/png,image/jpeg,image/webp" onChange={handleImageUpload} />
            {imageName && <small className="muted">Attached: {imageName}</small>}
            <input type="text" placeholder="Optional OCR text transcript if Tesseract binary is absent" value={ocrOverride} onChange={e => setOcrOverride(e.target.value)} />
          </div>
        </div>

        <details className="mm-details" open>
          <summary><Mail size={14} /> Email & Header Evidence (optional)</summary>
          <div className="mm-grid">
            <input type="text" placeholder="Sender (e.g. alerts@domain.com)" value={emailSender} onChange={e => setEmailSender(e.target.value)} />
            <input type="text" placeholder="Reply-To address" value={emailReplyTo} onChange={e => setEmailReplyTo(e.target.value)} />
            <input type="text" placeholder="Email subject" value={emailSubject} onChange={e => setEmailSubject(e.target.value)} />
            <input type="text" placeholder="Authentication-Results (e.g. spf=fail dkim=fail)" value={emailAuth} onChange={e => setEmailAuth(e.target.value)} />
          </div>
          <textarea rows={3} placeholder="Email body text..." value={emailBody} onChange={e => setEmailBody(e.target.value)} />
        </details>

        <details className="mm-details">
          <summary><FileText size={14} /> Security Logs (JSON) & Document Text (optional)</summary>
          <div className="mm-grid">
            <textarea rows={3} placeholder='[{"timestamp":"...","user_id":"u1","ip_address":"198.51.100.1","country":"US","device_id":"d1","status":"failed"}]' value={logsJson} onChange={e => setLogsJson(e.target.value)} />
            <div>
              <input type="text" placeholder="Document filename (e.g. notice.pdf)" value={docFilename} onChange={e => setDocFilename(e.target.value)} />
              <textarea rows={2} placeholder="Submitted document text excerpt..." value={docText} onChange={e => setDocText(e.target.value)} />
            </div>
          </div>
        </details>

        <div className="mm-actions">
          <button type="submit" className="button primary" disabled={loading}>
            {loading ? <Loader2 className="spin" size={16} /> : <Layers size={16} />}
            <span>{loading ? 'Analyzing modalities...' : 'Run Multimodal Assessment'}</span>
          </button>
          <button type="button" className="button secondary" disabled={agentBusy} onClick={handleAgentInvestigation}>
            {agentBusy ? <Loader2 className="spin" size={16} /> : <Bot size={16} />}
            <span>{agentBusy ? 'Running 10 Agents...' : 'Escalate to Multi-Agent Investigation'}</span>
          </button>
        </div>
      </form>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}
      {agentBanner && (
        <div className="notice info" role="status">
          <Bot size={17} />
          <span>{agentBanner}</span>
          {onNavigateToAgents && <button type="button" className="text-button inline-link" onClick={onNavigateToAgents}>View Agent Monitor</button>}
        </div>
      )}

      {result && (
        <div className="result-stack">
          <div className={`result-banner risk-${result.assessment.legacy_risk_level.toLowerCase()}`}>
            <span className="result-icon">
              {result.assessment.allowed ? <ShieldCheck size={22} /> : <ShieldAlert size={22} />}
            </span>
            <div className="result-copy">
              <span className="eyebrow">EXPLAINABLE ASSESSMENT · {result.assessment.assessment_id}</span>
              <h2>{result.assessment.risk_category} Risk ({result.assessment.overall_risk_score}/100)</h2>
              <p>{result.assessment.explanation}</p>
            </div>
            <div className="result-stat">
              <strong>{(result.assessment.model_confidence * 100).toFixed(0)}%</strong>
              <span>Confidence · Anomaly {(result.assessment.anomaly_score * 100).toFixed(0)}%</span>
            </div>
          </div>

          {result.correlations.length > 0 && (
            <div className="panel">
              <h3>Cross-Modal Correlations</h3>
              <ul className="reason-list">
                {result.correlations.map((c, idx) => <li key={idx}><span className="reason-dot" /><span>{c}</span></li>)}
              </ul>
            </div>
          )}

          <div className="result-grid">
            {Object.values(result.modalities).map(mod => (
              <article key={mod.modality} className="panel">
                <div className="panel-heading">
                  <div>
                    <span className="eyebrow">{mod.modality.toUpperCase()}</span>
                    <h3>Score: {mod.score}/100</h3>
                  </div>
                  <span className="risk-pill">Conf {(mod.confidence * 100).toFixed(0)}%</span>
                </div>
                <p>{mod.summary}</p>
                {mod.evidence.length > 0 && (
                  <ul className="reason-list">
                    {mod.evidence.map((ev, i) => <li key={i}><span className="reason-dot" /><span>{ev.indicator}</span></li>)}
                  </ul>
                )}
              </article>
            ))}
          </div>

          <div className="result-grid">
            <article className="panel">
              <h3>MITRE ATT&amp;CK &amp; Sources</h3>
              <div className="chip-row">
                {result.assessment.mitre_techniques.map(t => (
                  <span key={t.id} className="mitre-chip">{t.id}: {t.name}</span>
                ))}
                {result.assessment.mitre_techniques.length === 0 && <span className="muted">No ATT&amp;CK techniques mapped.</span>}
              </div>
              <p className="field-note">Sources: {result.assessment.threat_intel_sources.join(', ')}</p>
            </article>
            <article className="panel">
              <h3>Confidence Caveats &amp; Recommended Controls</h3>
              <ul className="reason-list">
                {result.assessment.recommended_actions.map(a => (
                  <li key={a.action_id}><span className="reason-dot" /><span><strong>{a.title}</strong> ({a.mode}) — {a.rationale}</span></li>
                ))}
                {result.assessment.limitations.map((l, idx) => (
                  <li key={`lim-${idx}`}><span className="reason-dot" /><span><em>Limitation:</em> {l}</span></li>
                ))}
              </ul>
            </article>
          </div>
        </div>
      )}
    </section>
  );
}
