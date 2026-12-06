"""Multimodal Threat Detection /api/v2/analyze/* endpoints (Module 1)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.api.v2.deps import get_v2_actor
from app.schemas.v2 import (
    DocumentAnalysisRequest,
    EmailAnalysisRequest,
    ImageAnalysisRequest,
    LogAnalysisRequest,
    MultimodalAnalysisRequest,
    MultimodalAnalysisResponse,
    SMSAnalysisRequest,
    TransactionAnalysisRequest,
)
from app.services.multimodal.pipeline import execute_multimodal_pipeline
from app.services.v2_store import gaai_repository

router = APIRouter(prefix="/api/v2", tags=["Multimodal Analysis v2"])


@router.post("/analyze/multimodal", response_model=MultimodalAnalysisResponse)
def analyze_multimodal_endpoint(body: MultimodalAnalysisRequest, request: Request):
    account_id, actor = get_v2_actor(request)
    try:
        result = execute_multimodal_pipeline(body, account_id=account_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if body.run_agents:
        from app.agents.orchestrator import agent_orchestrator
        exec_record = agent_orchestrator.run_investigation(body, account_id=account_id)
        result.agent_execution_id = exec_record.execution_id

    gaai_repository.append_audit_log(
        actor=actor,
        action="multimodal_analysis",
        target_type="assessment",
        target_id=result.assessment.assessment_id,
        outcome=result.assessment.risk_category,
        details={"modalities": list(result.modalities.keys()), "score": result.assessment.overall_risk_score},
        account_id=account_id,
    )
    return result


@router.post("/analyze/email", response_model=MultimodalAnalysisResponse)
def analyze_email_endpoint(body: EmailAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    return execute_multimodal_pipeline(MultimodalAnalysisRequest(email=body), account_id=account_id)


@router.post("/analyze/sms", response_model=MultimodalAnalysisResponse)
def analyze_sms_endpoint(body: SMSAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    return execute_multimodal_pipeline(MultimodalAnalysisRequest(sms=body), account_id=account_id)


@router.post("/analyze/image", response_model=MultimodalAnalysisResponse)
def analyze_image_endpoint(body: ImageAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    try:
        return execute_multimodal_pipeline(MultimodalAnalysisRequest(image=body), account_id=account_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/analyze/logs", response_model=MultimodalAnalysisResponse)
def analyze_logs_endpoint(body: LogAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    return execute_multimodal_pipeline(MultimodalAnalysisRequest(logs=body.logs), account_id=account_id)


@router.post("/analyze/transactions", response_model=MultimodalAnalysisResponse)
def analyze_transactions_endpoint(body: TransactionAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    return execute_multimodal_pipeline(MultimodalAnalysisRequest(transactions=body.transactions), account_id=account_id)


@router.post("/analyze/document", response_model=MultimodalAnalysisResponse)
def analyze_document_endpoint(body: DocumentAnalysisRequest, request: Request):
    account_id, _ = get_v2_actor(request)
    try:
        return execute_multimodal_pipeline(MultimodalAnalysisRequest(document=body), account_id=account_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/assessments")
def list_assessments_endpoint(request: Request, limit: int = 30):
    account_id, _ = get_v2_actor(request)
    return {"items": gaai_repository.list_items("threat_assessments", account_id=account_id, limit=min(100, max(1, limit)))}
