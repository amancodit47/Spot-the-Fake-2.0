# Spot the Fake 2.0 (GAAI-MMIS)

**Spot the Fake 2.0** evolves the original URL phishing detector, Chrome Manifest V3 extension, React dashboard, and FastAPI backend into a modular **Enterprise & Financial Cybersecurity Intelligence Platform** powered by **Generative and Agentic Artificial Intelligence for Multi-Modal Intelligent Systems (GAAI-MMIS)**.

All original `/api/v1/*` detection, authentication, activity, threat-cache, and Chrome extension workflows remain fully backward-compatible while `/api/v2/*` introduces multimodal detection, multi-agent orchestration, RAG-grounded threat explanations, banking/UPI fraud analytics, threat intelligence adapters, predictive graphing, and approval-gated incident response.

## Capability Status

| Capability | Status | Implementation |
| --- | --- | --- |
| URL phishing detection & RDAP domain intelligence | Enhanced (`/api/v1` + `/api/v2`) | Bundled NumPy URL model, search-query policy, RDAP lookup |
| Browser protection (Chrome MV3 + DNR) | Preserved | Unpacked `extension/` content scripts, service worker, DNR |
| Multimodal threat detection | Implemented (`/api/v2/analyze/*`) | URL, website text/DOM, OpenCV+OCR screenshots, email headers, SMS, security logs, passive documents |
| Agentic AI orchestration | Implemented (`/api/v2/agents/*`) | 10 specialized agents via bounded `StateGraph`-style orchestrator |
| Generative AI & RAG Analyst | Implemented (`/api/v2/assistant/*`) | TF-IDF grounded retrieval + OpenAI / Ollama / deterministic local synthesizer |
| Financial & banking fraud intelligence | Implemented (`/api/v2/fraud/*`) | IsolationForest + RandomForest transaction anomaly model (synthetic baseline), UPI scam analyzer, configurable brand registry |
| Threat intelligence & MITRE ATT&CK | Implemented (`/api/v2/threat-intelligence*`) | Local MITRE ATT&CK + IOC store always active; VirusTotal, URLhaus, Google Safe Browsing, AbuseIPDB, OTX adapters via optional env keys |
| Controlled incident response & audit | Implemented (`/api/v2/incidents`, `/response/approve`, `/audit-logs`) | Advisory / Approval / Policy modes with safety guardrails and SHA-256 hash-chained audit logs |
| Predictive analytics & Threat Graph | Implemented (`/api/v2/analytics/*`) | EWMA trend forecast + NetworkX relationship graph |

## Technology & Repository Layout

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS (`src/components/`, `src/services/gaaiApi.ts`).
- **Backend:** Python, FastAPI, Pydantic v2, NumPy, scikit-learn, OpenCV, Pillow, NetworkX (`backend/app/`, `backend/ml/`).
- **Extension:** Chrome Manifest V3 (`extension/`).
- **API Proxy:** Vercel Node.js function forwarding `/api/v1/*`, `/api/v2/*`, and `/api/health` (`api/proxy-handler.mjs`).
- **Architecture & Governance Docs:** `documentation/architecture.md`, `documentation/agents.md`, `documentation/model_evaluation.md`, `documentation/security.md`.

## API Overview

- **Preserved v1:** `POST /api/v1/precheck`, `POST /api/v1/analyze-page`, `POST /api/analyze/url`, `/api/v1/auth/*`, `/api/v1/security-events*`, `/api/v1/threat-cache*`, `GET /health`, `GET /ready`.
- **Multimodal v2:** `POST /api/v2/analyze/multimodal`, `/email`, `/sms`, `/image`, `/logs`, `/transactions`, `/document`, `GET /api/v2/assessments`.
- **Agentic AI v2:** `POST /api/v2/agents/investigate`, `GET /api/v2/agents/executions`, `GET /api/v2/agents/catalog`.
- **AI Analyst (RAG):** `POST /api/v2/assistant/chat`, `GET /api/v2/assistant/knowledge`.
- **Financial Fraud v2:** `POST /api/v2/fraud/upi`, `GET /api/v2/fraud/analytics`, `GET|POST /api/v2/fraud/brands`, `GET /api/v2/fraud/sample-transactions`.
- **Threat Intel & Predictive Analytics:** `GET /api/v2/threat-intelligence`, `POST /api/v2/threat-intelligence/lookup`, `GET /api/v2/analytics/predictive`, `GET /api/v2/analytics/graph`.
- **Incidents, Approvals & Audit:** `GET|POST /api/v2/incidents`, `PATCH /api/v2/incidents/{id}`, `POST /api/v2/response/approve`, `GET /api/v2/audit-logs`, `GET /api/v2/reports`.

## Local Development, Tests & Model Evaluation

1. **Frontend:**
   ```bash
   npm ci --ignore-scripts
   npm run dev
   ```
2. **Backend:**
   ```powershell
   Copy-Item .env.example .env
   python -m pip install -r backend/requirements.txt
   cd backend
   python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
3. **Tests & Evaluation:**
   ```bash
   npm test
   npm run lint
   npm run build
   python -m unittest discover -s backend/tests -v
   python backend/ml/evaluation/evaluate_gaai_mmis.py
   ```

## Responsible Use & Financial Privacy

Spot the Fake 2.0 is an intelligent threat detection, investigation, and mitigation assistance platform—never a guarantee against all cyberattacks. Prototype transaction anomaly detection uses anonymized synthetic datasets; never submit or store live customer passwords, OTPs, CVVs, PINs, or payment credentials.
