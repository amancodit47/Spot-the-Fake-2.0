"""Agentic AI Cybersecurity Orchestration /api/v2/agents endpoints (Module 2)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.agents.orchestrator import agent_orchestrator
from app.api.v2.deps import get_v2_actor
from app.schemas.v2 import AgentExecutionRecord, AgentInvestigationRequest
from app.services.v2_store import gaai_repository

router = APIRouter(prefix="/api/v2/agents", tags=["Agentic AI v2"])


AGENT_CATALOG = [
    {"name": "EmailSecurityAgent", "responsibility": "Detects phishing emails, header spoofing, SMS smishing, and risky attachments"},
    {"name": "URLIntelligenceAgent", "responsibility": "Investigates URL features, phishing probability, redirects, and domain age"},
    {"name": "PhishingDetectionAgent", "responsibility": "Analyzes webpage text, DOM forms, password fields, and social engineering"},
    {"name": "VisualIntelligenceAgent", "responsibility": "Inspects screenshots via OpenCV login-UI geometry and OCR brand correlation"},
    {"name": "BehavioralAnalysisAgent", "responsibility": "Detects brute-force bursts, geo-hops, and account takeover in security logs"},
    {"name": "FinancialFraudAgent", "responsibility": "Scores transaction anomalies (IsolationForest + RF) and UPI/QR payment scams"},
    {"name": "ThreatIntelligenceAgent", "responsibility": "Queries normalized threat intelligence feeds and internal IOC store"},
    {"name": "RiskAssessmentAgent", "responsibility": "Computes calibrated explainable risk score, confidence, and MITRE mapping"},
    {"name": "IncidentResponseAgent", "responsibility": "Creates approval-gated incidents and recommends reversible defensive actions"},
    {"name": "ReportingAgent", "responsibility": "Generates structured investigation briefs and executive summaries"},
]


@router.get("/catalog")
def agent_catalog_endpoint():
    return {"agents": AGENT_CATALOG, "orchestrator": "LangGraph-compatible StateGraph"}


@router.post("/investigate", response_model=AgentExecutionRecord)
def investigate_endpoint(body: AgentInvestigationRequest, request: Request):
    account_id, actor = get_v2_actor(request)
    try:
        record = agent_orchestrator.run_investigation(
            body.payload, max_steps=body.max_steps, account_id=account_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    gaai_repository.append_audit_log(
        actor=actor,
        action="agent_investigation",
        target_type="agent_execution",
        target_id=record.execution_id,
        outcome=record.status,
        details={"risk_category": record.assessment.risk_category, "incident_id": record.incident_id},
        account_id=account_id,
    )
    return record


@router.get("/executions")
def list_agent_executions_endpoint(request: Request, limit: int = 25):
    account_id, _ = get_v2_actor(request)
    items = gaai_repository.list_items("agent_executions", account_id=account_id, limit=min(100, max(1, limit)))
    return {"items": items, "total": len(items)}
