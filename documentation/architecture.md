# Spot the Fake 2.0 — GAAI-MMIS Architecture

Spot the Fake 2.0 evolves the existing URL phishing detector, Chrome Manifest V3 extension, React dashboard, and FastAPI backend into an **Enterprise & Financial Cybersecurity Intelligence Platform** powered by **Generative and Agentic Artificial Intelligence for Multi-Modal Intelligent Systems (GAAI-MMIS)** while preserving 100% backward compatibility with `/api/v1/*` routes and the browser extension.

## Logical Architecture

```mermaid
flowchart LR
    subgraph Clients["Client Applications"]
        Web["React 18 Dashboard"]
        Ext["Chrome MV3 Extension"]
    end

    subgraph Gateway["API Gateway & Security Controls"]
        Proxy["Vercel API Proxy (/api/v1, /api/v2)"]
        FastAPI["FastAPI Backend + SSRF / Upload / PII Guards"]
    end

    subgraph Multimodal["Module 1 & 4: Multimodal Engine"]
        URL["URL NumPy Model + RDAP"]
        Text["Website Content + DOM + NLP"]
        Visual["Screenshot OpenCV + OCR"]
        Msg["Email Headers / SMS / UPI / Docs"]
        Behav["Security Logs & Tx Anomaly (IF + RF)"]
    end

    subgraph Intelligence["Modules 2, 3, 5, 7, 8"]
        Agents["10-Agent StateGraph Orchestrator"]
        RAG["TF-IDF RAG + LLM Provider Abstraction"]
        Intel["Threat Intel Hub + MITRE ATT&CK"]
        Risk["Explainable Risk Engine v2"]
        Graph["Predictive Analytics + NetworkX Graph"]
    end

    subgraph Governance["Module 6 & Storage"]
        Resp["Approval-Gated Incident Response"]
        Audit["Hash-Chained Audit Logs + MongoDB"]
    end

    Web --> Proxy --> FastAPI
    Ext --> FastAPI
    FastAPI --> Multimodal
    Multimodal --> Agents
    Multimodal --> Risk
    Intel --> Risk
    Risk --> Resp --> Audit
    Audit --> RAG
    Audit --> Graph
```

## Module Boundaries

- **Backward-Compatible Core (`/api/v1/*`)**: `precheck.py`, `page_analysis.py`, `analysis.py`, `auth.py`, `security_events.py`, `threat_cache.py`, and `risk_engine.py` remain untouched in contract.
- **Multimodal Detection (`app/services/multimodal/`)**: Independent analyzers for URLs, website text/DOM, OpenCV/OCR screenshots, email headers/bodies, SMS/UPI lures, security logs, and passive document inspection.
- **Agentic AI (`app/agents/orchestrator.py`)**: Typed `AgentState` graph runner coordinating 10 specialized agents with step limits, per-agent timing, error isolation, and execution history persistence.
- **Generative AI & RAG (`app/rag/rag_engine.py`, `app/services/llm_provider.py`)**: TF-IDF retrieval over curated security playbooks, MITRE ATT&CK knowledge, and user-scoped incidents/assessments, backed by OpenAI, Ollama, or the deterministic local evidence synthesizer fallback.
- **Financial Fraud (`app/services/fraud/`, `ml/anomaly_detection/`)**: IsolationForest + RandomForest transaction anomaly ensemble on anonymized synthetic baselines, UPI scam detection, and configurable financial brand registry.
- **Threat Intelligence (`app/services/threat_intel/`)**: Independent adapters for VirusTotal, URLhaus, Google Safe Browsing, AbuseIPDB, AlienVault OTX, local MITRE ATT&CK mapping, and internal IOC correlation.
- **Controlled Incident Response (`app/services/response/incident_service.py`)**: Advisory, approval-based, and restricted policy-based workflows with tamper-evident SHA-256 hash-chained audit logs.
