import { sanitizeUrlForAnalysis } from '../../extension/url-privacy.mjs';
import { authApiBase, authApiUrl, bootstrapCsrf } from './authApi';

export interface PrecheckResponse {
  allowed: boolean; risk_score: number; risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN'; risk_points: number;
  reasons: string[]; phishing_probability: number; legitimate_probability: number;
  features: Record<string, number>; domain_intelligence: { domain: string; registration_available: boolean; registration_date: string | null; domain_age_days: number | null; domain_age_risk: string; lookup_error: string | null };
  scan_reference?: string | null;
}

const baseUrl = authApiBase;

export function redactForAnalysis(raw: string): string {
  return sanitizeUrlForAnalysis(raw);
}

function validPrecheck(value: unknown): value is PrecheckResponse {
  if (!value || typeof value !== 'object') return false;
  const r = value as Partial<PrecheckResponse>;
  const domain = r.domain_intelligence;
  return typeof r.allowed === 'boolean' && Number.isFinite(r.risk_score) && Number.isInteger(r.risk_points) && ['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN'].includes(String(r.risk_level)) && Array.isArray(r.reasons) && r.reasons.length <= 30 && r.reasons.every(x => typeof x === 'string' && x.length <= 1000) && Number.isFinite(r.phishing_probability) && r.phishing_probability! >= 0 && r.phishing_probability! <= 1 && Number.isFinite(r.legitimate_probability) && r.legitimate_probability! >= 0 && r.legitimate_probability! <= 1 && !!r.features && typeof r.features === 'object' && Object.keys(r.features).length <= 100 && Object.values(r.features).every(x => typeof x === 'number' && Number.isFinite(x)) && !!domain && typeof domain.domain === 'string' && typeof domain.registration_available === 'boolean' && (domain.registration_date === null || typeof domain.registration_date === 'string') && (domain.domain_age_days === null || Number.isFinite(domain.domain_age_days)) && typeof domain.domain_age_risk === 'string' && (domain.lookup_error === null || typeof domain.lookup_error === 'string');
}

export async function analyzeUrl(raw: string): Promise<PrecheckResponse> {
  let url: URL;
  try { url = new URL(raw.includes('://') ? raw : `https://${raw}`); } catch { throw new Error('Enter a valid website URL.'); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) throw new Error('Enter a valid HTTP or HTTPS URL without embedded credentials.');
  const controller = new AbortController(); const timer = window.setTimeout(() => controller.abort(), 10000);
  try {
    let csrfToken = '';
    try { csrfToken = await bootstrapCsrf(); } catch { /* direct mode */ }
    const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json' };
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
    const response = await fetch(authApiUrl('/v1/precheck'), { method: 'POST', credentials: 'include', headers, body: JSON.stringify({ url: redactForAnalysis(url.toString()) }), signal: controller.signal });
    if (!response.ok) throw new Error(`Analysis service returned HTTP ${response.status}.`);
    const data: unknown = await response.json();
    if (!validPrecheck(data)) throw new Error('Analysis service returned an invalid response.');
    window.dispatchEvent(new Event('security-activity-updated'));
    return data;
  } catch (e) { if (e instanceof Error && e.name === 'AbortError') throw new Error('Analysis timed out. Check the backend connection and try again.'); throw e; }
  finally { window.clearTimeout(timer); }
}

export async function checkBackend(): Promise<boolean> {
  try { const response = await fetch(`${baseUrl()}/health`, { signal: AbortSignal.timeout(3000), headers: { Accept: 'application/json' } }); const body = await response.json(); return response.ok && body?.status === 'healthy'; } catch { return false; }
}
