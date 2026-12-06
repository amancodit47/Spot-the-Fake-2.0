"""Threat Intelligence, Predictive Analytics, and Threat Relationship Graph /api/v2 endpoints (Modules 5 & 7)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.api.v2.deps import get_v2_actor
from app.schemas.v2 import ThreatLookupRequest
from app.services.analytics.predictive_analytics import (
    build_threat_relationship_graph,
    compute_predictive_analytics,
)
from app.services.threat_intel.adapters import threat_intel_hub
from app.services.threat_intel.mitre_attack import MITRE_TECHNIQUES
from app.services.v2_store import gaai_repository

router = APIRouter(prefix="/api/v2", tags=["Threat Intelligence & Analytics v2"])


@router.get("/threat-intelligence")
def get_threat_intelligence_endpoint(request: Request, limit: int = 50):
    get_v2_actor(request)
    indicators = gaai_repository.list_items("threat_indicators", limit=min(100, max(1, limit)))
    return {
        "indicators": indicators,
        "providers": threat_intel_hub.provider_status(),
        "mitre_catalog": list(MITRE_TECHNIQUES.values()),
    }


@router.post("/threat-intelligence/lookup")
def lookup_threat_intelligence_endpoint(body: ThreatLookupRequest, request: Request):
    get_v2_actor(request)
    try:
        return threat_intel_hub.lookup_indicator(body.indicator, body.indicator_type)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/threat-intelligence/providers")
def list_providers_endpoint():
    return {"providers": threat_intel_hub.provider_status()}


@router.get("/analytics/predictive")
def predictive_analytics_endpoint(request: Request):
    account_id, _ = get_v2_actor(request)
    return compute_predictive_analytics(account_id=account_id)


@router.get("/analytics/graph")
def threat_graph_endpoint(request: Request):
    account_id, _ = get_v2_actor(request)
    return build_threat_relationship_graph(account_id=account_id)
