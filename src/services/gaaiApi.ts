import { authApiUrl, bootstrapCsrf } from './authApi';

export type RiskCategory = 'Informational' | 'Low' | 'Medium' | 'High' | 'Critical';

export interface EvidenceItem {
  modality: string;
  indicator: string;
  severity: RiskCategory;
  weight: number;
  confidence: number;
  source: string;
  details: Record<string, unknown>;
}

export interface ModalityFinding {
  modality: string;
  status: 'analyzed' | 'skipped' | 'error';
  score: number;
  confidence: number;
  summary: string;
  signals: Record<string, unknown>;
  evidence: EvidenceItem[];
}

export interface RecommendedAction {
  action_id: string;
  title: string;
  action_type: string;
  mode: 'advisory' | 'approval_based' | 'policy_based';
  reversible: boolean;
  requires_approval: boolean;
  executed_automatically: boolean;
  rationale: string;
}

export interface ExplainableRiskAssessment {
  assessment_id: string;
  overall_risk_score: number;
  risk_category: RiskCategory;
  legacy_risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN';
  model_confidence: number;
  anomaly_score: number;
  allowed: boolean;
  explanation: string;
  evidence_items: EvidenceItem[];
  model_predictions: Record<string, unknown>;
  threat_intel_sources: string[];
  mitre_techniques: Array<{ id: string; name: string; tactic: string; description: string }>;
  limitations: string[];
  recommended_actions: RecommendedAction[];
  created_at: string;
}

export interface MultimodalResponse {
  assessment: ExplainableRiskAssessment;
  modalities: Record<string, ModalityFinding>;
  correlations: string[];
  agent_execution_id?: string | null;
}

export interface AgentStepResult {
  agent_name: string;
  status: 'completed' | 'skipped' | 'failed' | 'timed_out';
  duration_ms: number;
  summary: string;
  findings: Record<string, unknown>;
  error?: string | null;
}

export interface AgentExecutionRecord {
  execution_id: string;
  status: 'completed' | 'partial' | 'failed';
  started_at: string;
  completed_at: string;
  total_duration_ms: number;
  steps: AgentStepResult[];
  assessment: ExplainableRiskAssessment;
  incident_id?: string | null;
  report_markdown: string;
}

export interface SecurityIncident {
  incident_id: string;
  title: string;
  description: string;
  severity: RiskCategory;
  category: string;
  status: string;
  assessment_id?: string | null;
  indicators: string[];
  recommended_actions: RecommendedAction[];
  approvals: Array<{
    approval_id: string;
    action_id: string;
    action_type: string;
    decision: string;
    notes: string;
    decided_by: string;
    decided_at: string;
  }>;
  assigned_to?: string | null;
  created_at: string;
}

export interface AssistantChatResponse {
  answer: string;
  verified_evidence: string[];
  ai_interpretation: string;
  uncertainty_notes: string[];
  citations: Array<{ source_id: string; source_type: string; title: string; excerpt: string; score: number }>;
  provider: string;
  generated_report?: string | null;
}

export interface PredictiveAnalytics {
  total_assessments: number;
  total_incidents: number;
  high_or_critical_count: number;
  financial_fraud_event_count: number;
  risk_distribution: Record<string, number>;
  recurring_domains: Array<{ domain: string; sightings: number; severity: string; brands: string[] }>;
  top_impersonated_brands: Array<{ brand: string; hits: number }>;
  top_mitre_techniques: Array<{ technique: string; count: number }>;
  daily_trend: Array<{ date: string; count: number; avg_risk_score: number }>;
  forecast: { trend_direction: string; projected_avg_risk_score: number; methodology: string };
}

export interface ThreatGraph {
  node_count: number;
  edge_count: number;
  nodes: Array<{ id: string; label: string; kind: string; severity: string }>;
  edges: Array<{ source: string; target: string; relation: string }>;
}

async function v2Request<T>(path: string, options: { method?: string; body?: unknown; timeoutMs?: number } = {}): Promise<T> {
  const method = options.method || 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    try {
      headers['X-CSRF-Token'] = await bootstrapCsrf();
    } catch {
      // Allow public / local mode if CSRF bootstrap is skipped
    }
  }
  const response = await fetch(authApiUrl(path), {
    method,
    credentials: 'include',
    headers,
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
    signal: AbortSignal.timeout(options.timeoutMs ?? 15000),
  });
  if (!response.ok) {
    let detail = `Request failed (${response.status}).`;
    try {
      const errBody = await response.json();
      if (typeof errBody?.detail === 'string') detail = errBody.detail;
    } catch { /* fallback */ }
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export function runMultimodalAnalysis(payload: Record<string, unknown>): Promise<MultimodalResponse> {
  return v2Request('/v2/analyze/multimodal', { method: 'POST', body: payload, timeoutMs: 25000 });
}

export function listAssessments(limit = 20): Promise<{ items: ExplainableRiskAssessment[] }> {
  return v2Request(`/v2/assessments?limit=${limit}`);
}

export function runAgentInvestigation(payload: Record<string, unknown>, maxSteps = 15): Promise<AgentExecutionRecord> {
  return v2Request('/v2/agents/investigate', { method: 'POST', body: { payload, max_steps: maxSteps }, timeoutMs: 30000 });
}

export function getAgentCatalog(): Promise<{ agents: Array<{ name: string; responsibility: string }>; orchestrator: string }> {
  return v2Request('/v2/agents/catalog');
}

export function getAgentExecutions(limit = 20): Promise<{ items: AgentExecutionRecord[]; total: number }> {
  return v2Request(`/v2/agents/executions?limit=${limit}`);
}

export function askCyberAnalyst(body: { question: string; assessment_id?: string; incident_id?: string; include_report?: boolean }): Promise<AssistantChatResponse> {
  return v2Request('/v2/assistant/chat', { method: 'POST', body, timeoutMs: 20000 });
}

export function getThreatIntelligence(): Promise<{
  indicators: Array<{ indicator: string; indicator_type: string; severity: string; sightings: number; impersonated_brands: string[]; mitre_techniques: string[]; last_seen_at: string }>;
  providers: Array<{ provider_id: string; name: string; configured: boolean; mode: string; purpose: string }>;
  mitre_catalog: Array<{ id: string; name: string; tactic: string; description: string }>;
}> {
  return v2Request('/v2/threat-intelligence');
}

export function lookupThreatIndicator(indicator: string, indicator_type = 'auto'): Promise<{
  indicator: string; indicator_type: string; domain?: string | null; reputation_score: number; malicious_hit_count: number;
  providers_queried: string[]; provider_results: Array<Record<string, unknown>>; cached: boolean;
}> {
  return v2Request('/v2/threat-intelligence/lookup', { method: 'POST', body: { indicator, indicator_type } });
}

export function getPredictiveAnalytics(): Promise<PredictiveAnalytics> {
  return v2Request('/v2/analytics/predictive');
}

export function getThreatGraph(): Promise<ThreatGraph> {
  return v2Request('/v2/analytics/graph');
}

export function getSampleTransactions(): Promise<{ disclaimer: string; transactions: Array<Record<string, unknown>> }> {
  return v2Request('/v2/fraud/sample-transactions');
}

export function analyzeTransactions(transactions: Array<Record<string, unknown>>): Promise<MultimodalResponse> {
  return v2Request('/v2/analyze/transactions', { method: 'POST', body: { transactions } });
}

export function analyzeUpiScam(body: { upi_id?: string; upi_uri?: string; message?: string; amount?: number }): Promise<{
  upi_scam_score: number; is_suspicious: boolean; extracted_vpas: string[]; nlp_probability: number; indicators: string[];
}> {
  return v2Request('/v2/fraud/upi', { method: 'POST', body });
}

export function getFraudAnalytics(): Promise<{
  total_fraud_events: number; transaction_anomaly_events: number; upi_scam_events: number;
  brand_impersonation_counts: Array<{ brand: string; count: number }>;
}> {
  return v2Request('/v2/fraud/analytics');
}

export function getFinancialBrands(): Promise<{ brands: Array<{ brand_id: string; display_name: string; official_domains: string[]; sector: string }> }> {
  return v2Request('/v2/fraud/brands');
}

export function registerFinancialBrand(body: { brand_id: string; display_name: string; official_domains: string[]; sector: string; keywords: string[] }): Promise<{ brand: Record<string, unknown> }> {
  return v2Request('/v2/fraud/brands', { method: 'POST', body });
}

export function getIncidents(): Promise<{ items: SecurityIncident[]; total: number }> {
  return v2Request('/v2/incidents');
}

export function createIncident(body: { title: string; description: string; severity: RiskCategory; category: string; indicators: string[] }): Promise<SecurityIncident> {
  return v2Request('/v2/incidents', { method: 'POST', body });
}

export function approveIncidentAction(body: { incident_id: string; action_id: string; action_type: string; decision: 'approved' | 'rejected' | 'reverted'; notes: string }): Promise<{ approval: Record<string, unknown>; incident: SecurityIncident }> {
  return v2Request('/v2/response/approve', { method: 'POST', body });
}

export function getAuditLogs(): Promise<{ items: Array<{ audit_id: string; timestamp: string; actor: string; action: string; target_type: string; target_id: string; outcome: string; entry_hash: string }>; integrity: { valid: boolean; checked_entries: number } }> {
  return v2Request('/v2/audit-logs');
}

export function getIncidentReport(incidentId: string): Promise<{ report_markdown: string }> {
  return v2Request(`/v2/reports/${encodeURIComponent(incidentId)}`);
}
