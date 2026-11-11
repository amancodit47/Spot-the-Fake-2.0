import { useState, type FormEvent } from 'react';
import { AlertCircle, ArrowRight, Loader2, Search, ShieldCheck } from 'lucide-react';
import ScanResult from './ScanResult';
import { analyzeUrl, type PrecheckResponse } from '../services/analysisApi';
import { sanitizeUrlForAnalysis } from '../../extension/url-privacy.mjs';

function displayTarget(raw: string) { try { const url = new URL(raw.includes('://') ? raw : `https://${raw}`); url.search = ''; url.hash = ''; return sanitizeUrlForAnalysis(url.toString()); } catch { return 'Website URL hidden'; } }

export default function Scanner() {
  const [target, setTarget] = useState(''); const [result, setResult] = useState<PrecheckResponse | null>(null); const [error, setError] = useState(''); const [loading, setLoading] = useState(false);
  async function submit(event: FormEvent) { event.preventDefault(); if (!target.trim()) return; setError(''); setResult(null); setLoading(true); try { setResult(await analyzeUrl(target.trim())); } catch (e) { setError(e instanceof Error ? e.message : 'Could not reach the analysis service.'); } finally { setLoading(false); } }
  return <section className="page-wrap"><div className="page-heading"><div><div className="eyebrow">URL ANALYSIS</div><h1>Check a website</h1><p>Submit a URL to the configured Spot the Fake API for phishing risk analysis.</p></div></div>
    <div className="panel scan-panel"><form onSubmit={submit}><label htmlFor="scan-url">Website URL</label><div className="input-row"><input id="scan-url" type="text" inputMode="url" autoComplete="url" placeholder="https://example.com" value={target} onChange={e => setTarget(e.target.value)} disabled={loading} required /><button className="button primary" type="submit" disabled={loading || !target.trim()}>{loading ? <Loader2 className="spin" size={17} /> : <Search size={17} />}<span>{loading ? 'Analyzing' : 'Analyze URL'}</span></button></div><p className="field-note">URL and query values are minimized before transmission. The analysis uses URL features and domain registration intelligence.</p></form></div>
    {loading && <div className="notice info" role="status"><Loader2 className="spin" size={18} /> Contacting the analysis service…</div>}
    {error && <div className="notice error" role="alert"><AlertCircle size={18} /><span>{error} Ensure the FastAPI backend is running and configured for this dashboard.</span></div>}
    {result && <ScanResult result={result} target={displayTarget(target)} onNewScan={() => { setResult(null); setTarget(''); }} />}
    {!result && !loading && !error && <div className="empty-state"><span className="empty-icon"><ShieldCheck size={23} /></span><h2>Analysis results appear here</h2><p>No website is opened by this scanner. It sends the URL to the configured backend and displays the backend’s response.</p><button className="text-button" type="button" onClick={() => setTarget('https://example.com')}>Use a benign example <ArrowRight size={15} /></button></div>}
  </section>;
}
