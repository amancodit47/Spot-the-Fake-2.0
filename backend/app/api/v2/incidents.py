"""Incident Management, Approval Workflow, Audit Logs, and Security Reports /api/v2 endpoints (Modules 6 & 8)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.api.v2.deps import get_v2_actor
from app.schemas.v2 import IncidentCreateRequest, IncidentUpdateRequest, ResponseApprovalRequest
from app.services.response.incident_service import incident_service
from app.services.v2_store import gaai_repository, utc_now_iso

router = APIRouter(prefix="/api/v2", tags=["Incidents & Response v2"])


@router.get("/incidents")
def list_incidents_endpoint(request: Request, limit: int = 50):
    account_id, _ = get_v2_actor(request)
    items = incident_service.list_incidents(account_id=account_id, limit=min(100, max(1, limit)))
    return {"items": items, "total": len(items)}


@router.post("/incidents", status_code=201)
def create_incident_endpoint(body: IncidentCreateRequest, request: Request):
    account_id, actor = get_v2_actor(request)
    return incident_service.create_incident(
        title=body.title,
        description=body.description,
        severity=body.severity,
        category=body.category,
        assessment_id=body.assessment_id,
        indicators=body.indicators,
        recommended_actions=[a.model_dump() for a in body.recommended_actions],
        actor=actor,
        account_id=account_id,
    )


@router.patch("/incidents/{incident_id}")
def update_incident_endpoint(incident_id: str, body: IncidentUpdateRequest, request: Request):
    account_id, actor = get_v2_actor(request, required_roles={"admin", "analyst"})
    return incident_service.update_incident(
        incident_id=incident_id,
        updates=body.model_dump(exclude_none=True),
        actor=actor,
        account_id=account_id,
    )


@router.post("/response/approve")
def approve_response_endpoint(body: ResponseApprovalRequest, request: Request):
    account_id, actor = get_v2_actor(request, required_roles={"admin", "analyst"})
    return incident_service.process_approval(
        incident_id=body.incident_id,
        action_id=body.action_id,
        action_type=body.action_type,
        decision=body.decision,
        notes=body.notes,
        actor=actor,
        account_id=account_id,
    )


@router.get("/audit-logs")
def get_audit_logs_endpoint(request: Request, limit: int = 60):
    account_id, _ = get_v2_actor(request)
    items = gaai_repository.list_items("audit_logs", account_id=account_id, limit=min(200, max(1, limit)))
    integrity = gaai_repository.verify_audit_chain()
    return {"items": items, "integrity": integrity}


@router.get("/reports")
def list_security_reports_endpoint(request: Request):
    account_id, _ = get_v2_actor(request)
    incidents = incident_service.list_incidents(account_id=account_id, limit=25)
    assessments = gaai_repository.list_items("threat_assessments", account_id=account_id, limit=25)
    executions = gaai_repository.list_items("agent_executions", account_id=account_id, limit=20)
    return {
        "generated_at": utc_now_iso(),
        "summary": {
            "incident_count": len(incidents),
            "assessment_count": len(assessments),
            "agent_execution_count": len(executions),
        },
        "incidents": incidents,
        "recent_assessments": assessments[:10],
    }


@router.get("/reports/{incident_id}")
def generate_incident_report_endpoint(incident_id: str, request: Request):
    account_id, _ = get_v2_actor(request)
    inc = incident_service.get_incident(incident_id, account_id=account_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    assessment = None
    if inc.get("assessment_id"):
        assessment = gaai_repository.find_one(
            "threat_assessments", "assessment_id", inc["assessment_id"], account_id=account_id
        )

    indicators_md = "\n".join(f"- `{i}`" for i in inc.get("indicators", [])) or "- None recorded"
    approvals_md = "\n".join(
        f"- `{a.get('decided_at')}` — **{a.get('decision')}** `{a.get('action_type')}` by `{a.get('decided_by')}`"
        for a in inc.get("approvals", [])
    ) or "- Pending human review"

    markdown = (
        f"# Spot the Fake 2.0 — Incident Security Report ({inc['incident_id']})\n\n"
        f"- **Title:** {inc.get('title')}\n"
        f"- **Severity:** {inc.get('severity')} | **Status:** {inc.get('status')}\n"
        f"- **Category:** {inc.get('category')}\n"
        f"- **Created:** {inc.get('created_at')}\n\n"
        f"## Description\n{inc.get('description')}\n\n"
        f"## Indicators\n{indicators_md}\n\n"
        f"## Risk Assessment Details\n"
        + (
            f"- Score: {assessment.get('overall_risk_score')}/100 ({assessment.get('risk_category')})\n"
            f"- Confidence: {assessment.get('model_confidence')} | Anomaly Score: {assessment.get('anomaly_score')}\n"
            f"- Explanation: {assessment.get('explanation')}\n"
            if assessment
            else "- No linked multimodal assessment.\n"
        )
        + f"\n## Approval & Governance History\n{approvals_md}\n"
    )
    return {
        "incident": inc,
        "assessment": assessment,
        "report_markdown": markdown,
    }
