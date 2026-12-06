# Agentic AI Cybersecurity System (`GAAI-MMIS`)

Spot the Fake 2.0 coordinates **10 specialized cybersecurity agents** via a deterministic `StateGraph`-style orchestrator (`backend/app/agents/orchestrator.py`). Agents never execute arbitrary commands or irreversible financial actions; deterministic tools compute scores and facts while LLMs are restricted to grounded explanation and report summarization.

## Specialized Agent Roster

1. **EmailSecurityAgent** — Inspects email `From`/`Reply-To` mismatches, SPF/DKIM/DMARC headers, risky attachment extensions (metadata-only), SMS smishing, and passive document metadata.
2. **URLIntelligenceAgent** — Runs the bundled NumPy URL phishing model, search-URL policy sanitization, RDAP domain-age intelligence, and brand typosquatting checks.
3. **PhishingDetectionAgent** — Analyzes website text and HTML/DOM forms (password inputs, external form actions, OTP/PIN/CVV prompts) via `page_analyzer` and TF-IDF NLP classification.
4. **VisualIntelligenceAgent** — Validates PNG/JPEG/WebP magic bytes, detects login-card/input-field geometry via OpenCV, runs optional OCR (`pytesseract` or supplied transcript), and enforces the visual-only corroboration cap.
5. **BehavioralAnalysisAgent** — Evaluates authentication logs for failed-login bursts, multi-country dispersion, new-device account takeover (`T1078`), and IsolationForest session outliers.
6. **FinancialFraudAgent** — Executes the IsolationForest + RandomForest transaction anomaly ensemble and UPI reverse-collect scam analyzer on anonymized/synthetic data.
7. **ThreatIntelligenceAgent** — Queries normalized external feed adapters (when API keys are configured) and the internal IOC store without making external feeds mandatory.
8. **RiskAssessmentAgent** — Calls `compute_explainable_assessment()` to produce calibrated `overall_risk_score` (0–100), `risk_category`, `model_confidence`, `anomaly_score`, and MITRE ATT&CK mappings without double-counting.
9. **IncidentResponseAgent** — Automatically opens an approval-gated incident (`INC-*`) for `High` or `Critical` findings and attaches controlled `RecommendedAction` items.
10. **ReportingAgent** — Produces a structured Markdown investigation brief using `llm_provider` (OpenAI / Ollama / deterministic local fallback).

## Orchestration Guardrails

- **Loop Prevention**: Bounded by `max_steps` (default 15, maximum 30); excess nodes are skipped safely.
- **Error Isolation**: Each agent executes inside an exception-isolated wrapper recording `status`, `duration_ms`, and `error` without crashing downstream reporting.
- **Untrusted Data Isolation**: All email bodies, HTML, and OCR text pass through `sanitize_untrusted_text()` to redact PII and neutralize prompt-injection directives.
