from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, HttpUrl

from ml.inference.url_model import url_phishing_model
from app.services.risk_engine import calculate_security_risk
from app.services.domain_intelligence import (
    get_domain_intelligence,
)
from app.services.url_policy import is_trusted_loopback_url
from app.services.url_privacy import sanitize_url_for_analysis
from app.services.search_url_policy import risk_features_for_url
from fastapi import HTTPException
from app.services.authentication import optional_authenticated_user
from app.services.security_events import SecurityEventStoreUnavailable, get_security_event_repository

router = APIRouter(
    prefix="/api/v1",
    tags=["Precheck"],
)


class PrecheckRequest(BaseModel):
    url: HttpUrl = Field(max_length=2048)


class DomainIntelligenceResponse(BaseModel):
    domain: str
    registration_available: bool
    registration_date: str | None = None
    domain_age_days: int | None = None
    domain_age_risk: str
    lookup_error: str | None = None


class PrecheckResponse(BaseModel):
    allowed: bool
    risk_score: float
    risk_level: str
    risk_points: int
    reasons: list[str]
    phishing_probability: float
    legitimate_probability: float
    features: dict[str, float | int]
    domain_intelligence: DomainIntelligenceResponse
    scan_reference: str | None = None
    search_context: dict | None = None


@router.post("/precheck", response_model=PrecheckResponse)
def precheck(request: PrecheckRequest, http_request: Request):
    original_url = str(request.url)

    if is_trusted_loopback_url(original_url):
        return {
            "allowed": True,
            "risk_score": 0.0,
            "risk_level": "LOW",
            "risk_points": 0,
            "reasons": ["Loopback destinations are excluded from remote phishing analysis."],
            "phishing_probability": 0.0,
            "legitimate_probability": 1.0,
            "features": {},
            "domain_intelligence": {
                "domain": "localhost",
                "registration_available": False,
                "registration_date": None,
                "domain_age_days": None,
                "domain_age_risk": "UNKNOWN",
                "lookup_error": "Loopback destination; RDAP lookup skipped.",
            },
        }

    url = sanitize_url_for_analysis(original_url)
    if not url:
        raise HTTPException(status_code=422, detail="Invalid URL.")

    # ML prediction
    prediction = url_phishing_model.predict(url)
    scoring_features, search_context = risk_features_for_url(url, prediction["features"])

    # Domain intelligence
    domain_intelligence = get_domain_intelligence(url)

    # Combined security decision
    risk = calculate_security_risk(
        prediction,
        domain_intelligence,
        scoring_features=scoring_features,
    )

    response = {
        "allowed": risk["allowed"],
        "risk_score": prediction["phishing_probability"],
        "risk_level": risk["risk_level"],
        "risk_points": risk["risk_points"],
        "reasons": risk["reasons"],
        "phishing_probability": prediction["phishing_probability"],
        "legitimate_probability": prediction["legitimate_probability"],
        "features": prediction["features"],
        "domain_intelligence": domain_intelligence,
        "search_context": search_context,
    }
    user = optional_authenticated_user(http_request)
    if user:
        source = "extension" if getattr(http_request.state, "auth_transport", None) == "bearer" else "dashboard"
        try:
            response["scan_reference"] = get_security_event_repository().create_scan(
                str(user["_id"]), source, url, response
            )
        except SecurityEventStoreUnavailable:
            # Detection remains available even when the event store is down.
            response["scan_reference"] = None
    return response
