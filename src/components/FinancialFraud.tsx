import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, Building2, CreditCard, Loader2, ShieldAlert, Smartphone } from 'lucide-react';
import {
  analyzeTransactions,
  analyzeUpiScam,
  getFinancialBrands,
  getFraudAnalytics,
  getSampleTransactions,
  registerFinancialBrand,
  type MultimodalResponse,
} from '../services/gaaiApi';

export default function FinancialFraud() {
  const [txJson, setTxJson] = useState('');
  const [txResult, setTxResult] = useState<MultimodalResponse | null>(null);
  const [upiId, setUpiId] = useState('');
  const [upiUri, setUpiUri] = useState('');
  const [upiMessage, setUpiMessage] = useState('');
  const [upiResult, setUpiResult] = useState<Awaited<ReturnType<typeof analyzeUpiScam>> | null>(null);
  const [brands, setBrands] = useState<Array<{ brand_id: string; display_name: string; official_domains: string[]; sector: string }>>([]);
  const [analytics, setAnalytics] = useState<Awaited<ReturnType<typeof getFraudAnalytics>> | null>(null);
  const [brandId, setBrandId] = useState('');
  const [brandName, setBrandName] = useState('');
  const [brandDomains, setBrandDomains] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    Promise.all([getFinancialBrands(), getFraudAnalytics()])
      .then(([b, a]) => {
        setBrands(b.brands);
        setAnalytics(a);
      })
      .catch(() => { /* keep UI usable */ });
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function loadSyntheticDemo() {
    setError('');
    try {
      const sample = await getSampleTransactions();
      setTxJson(JSON.stringify(sample.transactions, null, 2));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load synthetic dataset.');
    }
  }

  async function runTransactionScan(event: FormEvent) {
    event.preventDefault();
    setError('');
    setLoading(true);
    try {
      const parsed = JSON.parse(txJson);
      if (!Array.isArray(parsed)) throw new Error('Transactions must be a JSON array.');
      const res = await analyzeTransactions(parsed);
      setTxResult(res);
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Transaction analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  async function runUpiScan(event: FormEvent) {
    event.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await analyzeUpiScam({ upi_id: upiId.trim(), upi_uri: upiUri.trim(), message: upiMessage.trim() });
      setUpiResult(res);
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'UPI scam check failed.');
    } finally {
      setLoading(false);
    }
  }

  async function addBrand(event: FormEvent) {
    event.preventDefault();
    if (!brandId.trim() || !brandName.trim() || !brandDomains.trim()) return;
    setError('');
    try {
      await registerFinancialBrand({
        brand_id: brandId.trim().toLowerCase(),
        display_name: brandName.trim(),
        official_domains: brandDomains.split(',').map(d => d.trim()).filter(Boolean),
        sector: 'banking',
        keywords: [brandName.trim().toLowerCase()],
      });
      setBrandId('');
      setBrandName('');
      setBrandDomains('');
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not register brand.');
    }
  }

  const txDetails = txResult?.modalities.transactions?.signals as {
    results?: Array<{ transaction_id: string; anomaly_score: number; flagged: boolean; reasons: string[] }>;
  } | undefined;

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">BANKING &amp; PAYMENT CYBERSECURITY</div>
          <h1>Financial Fraud Intelligence</h1>
          <p>Analyze anonymized synthetic transactions (IsolationForest + RandomForest), detect UPI/QR scams, and manage protected banking brands.</p>
        </div>
      </div>

      <div className="notice info">
        <ShieldAlert size={17} />
        <span>Prototype privacy policy: use anonymized or synthetic datasets only. Never submit real customer passwords, OTPs, CVVs, PINs, or card numbers.</span>
      </div>

      {analytics && (
        <div className="activity-stat-grid">
          <article className="panel activity-stat"><span className="eyebrow">FRAUD EVENTS</span><span className="activity-stat-value">{analytics.total_fraud_events}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">TX ANOMALIES</span><span className="activity-stat-value">{analytics.transaction_anomaly_events}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">UPI SCAMS</span><span className="activity-stat-value">{analytics.upi_scam_events}</span></article>
          <article className="panel activity-stat"><span className="eyebrow">MONITORED BRANDS</span><span className="activity-stat-value">{brands.length}</span></article>
        </div>
      )}

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}

      <div className="result-grid">
        <form className="panel" onSubmit={runTransactionScan}>
          <div className="panel-heading">
            <div><h3><CreditCard size={15} /> Transaction Anomaly Detection</h3><p>IsolationForest + RandomForest ensemble</p></div>
            <button type="button" className="button secondary" onClick={loadSyntheticDemo}>Load Synthetic Demo</button>
          </div>
          <textarea rows={7} placeholder="Load synthetic transactions or paste anonymized JSON array..." value={txJson} onChange={e => setTxJson(e.target.value)} required />
          <div className="mm-actions">
            <button type="submit" className="button primary" disabled={loading || !txJson.trim()}>
              {loading ? <Loader2 className="spin" size={15} /> : <CreditCard size={15} />}
              <span>Analyze Transactions</span>
            </button>
          </div>
          {txResult && txDetails?.results && (
            <div className="sub-results">
              <strong>Assessment: {txResult.assessment.risk_category} ({txResult.assessment.overall_risk_score}/100)</strong>
              <ul className="reason-list">
                {txDetails.results.map(r => (
                  <li key={r.transaction_id}>
                    <span className="reason-dot" />
                    <span><strong>{r.transaction_id}</strong> — anomaly {(r.anomaly_score * 100).toFixed(0)}% {r.flagged ? '(FLAGGED)' : '(Normal)'}: {r.reasons.join(' ')}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </form>

        <form className="panel" onSubmit={runUpiScan}>
          <div className="panel-heading">
            <div><h3><Smartphone size={15} /> UPI &amp; Payment Scam Analyzer</h3><p>Detect reverse-collect, fake refund, and VPA impersonation lures</p></div>
            <button
              type="button"
              className="button secondary"
              onClick={() => {
                setUpiId('refund-care@fakebank');
                setUpiUri('upi://pay?pa=refund-care@fakebank&am=2500&tn=Cashback%20Refund');
                setUpiMessage('Congratulations! Enter your UPI PIN to receive Rs 2500 cashback refund immediately.');
              }}
            >
              Load UPI Scam Demo
            </button>
          </div>
          <div className="mm-stack">
            <input type="text" placeholder="UPI ID / VPA (e.g. name@oksbi)" value={upiId} onChange={e => setUpiId(e.target.value)} />
            <input type="text" placeholder="UPI URI (e.g. upi://pay?pa=...)" value={upiUri} onChange={e => setUpiUri(e.target.value)} />
            <textarea rows={3} placeholder="Payment request or SMS/WhatsApp message..." value={upiMessage} onChange={e => setUpiMessage(e.target.value)} />
          </div>
          <div className="mm-actions">
            <button type="submit" className="button primary" disabled={loading}>Analyze UPI / Payment</button>
          </div>
          {upiResult && (
            <div className="sub-results">
              <strong>UPI Scam Score: {upiResult.upi_scam_score}/100 ({upiResult.is_suspicious ? 'Suspicious' : 'Low Risk'})</strong>
              <ul className="reason-list">
                {upiResult.indicators.map((ind, idx) => <li key={idx}><span className="reason-dot" /><span>{ind}</span></li>)}
              </ul>
            </div>
          )}
        </form>
      </div>

      <div className="panel brand-registry-panel">
        <div className="panel-heading">
          <div><h3><Building2 size={15} /> Configurable Financial &amp; Enterprise Brand Registry</h3><p>Reference domains used for corroborating brand impersonation (absence never auto-classifies fraud).</p></div>
        </div>
        <form className="brand-form-row" onSubmit={addBrand}>
          <input type="text" placeholder="brand_id (e.g. kotak)" value={brandId} onChange={e => setBrandId(e.target.value)} />
          <input type="text" placeholder="Display Name (e.g. Kotak Bank)" value={brandName} onChange={e => setBrandName(e.target.value)} />
          <input type="text" placeholder="Official domains (comma-separated)" value={brandDomains} onChange={e => setBrandDomains(e.target.value)} />
          <button type="submit" className="button secondary">Add Brand</button>
        </form>
        <div className="chip-row">
          {brands.map(b => (
            <span key={b.brand_id} className="mitre-chip">{b.display_name} ({b.sector}): {b.official_domains.join(', ')}</span>
          ))}
        </div>
      </div>
    </section>
  );
}
