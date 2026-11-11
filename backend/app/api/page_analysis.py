from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, HttpUrl, field_validator

from app.services.brand_intelligence import BRAND_DOMAINS, detect_brand_mismatches
from app.services.domain_intelligence import get_domain_intelligence
from app.services.risk_engine import calculate_security_risk
from app.services.url_policy import is_trusted_loopback_url
from app.services.url_privacy import sanitize_url_for_analysis
from app.services.search_url_policy import page_signals_for_risk, risk_features_for_url
from ml.inference.url_model import url_phishing_model

router = APIRouter(
    prefix="/api/v1",
    tags=["Page Analysis"],
)


class PageSignals(BaseModel):
    password_field_count: int = Field(default=0, ge=0, le=100)
    login_form_count: int = Field(default=0, ge=0, le=100)
    external_form_count: int = Field(default=0, ge=0, le=100)
    suspicious_text_count: int = Field(default=0, ge=0, le=100)
    urgency_signal: bool = False
    payment_signal: bool = False
    iframe_count: int = Field(default=0, ge=0, le=100)
    brand_claims: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("brand_claims")
    @classmethod
    def validate_brand_claims(cls, claims):
        if any(claim not in BRAND_DOMAINS for claim in claims):
            raise ValueError("Unsupported brand claim.")
        return list(dict.fromkeys(claims))


class PageAnalysisRequest(BaseModel):
    url: HttpUrl
    signals: PageSignals


@router.post("/analyze-page")
def analyze_page_endpoint(request: PageAnalysisRequest):
    original_url = str(request.url)

    if is_trusted_loopback_url(original_url):
        url = original_url
        return {
            "url": url,
            "allowed": True,
            "risk_level": "LOW",
            "risk_points": 0,
            "reasons": ["Loopback destinations are excluded from remote phishing analysis."],
            "phishing_probability": 0.0,
            "domain_intelligence": {
                "domain": "localhost",
                "registration_available": False,
                "registration_date": None,
                "domain_age_days": None,
                "domain_age_risk": "UNKNOWN",
                "lookup_error": "Loopback destination; RDAP lookup skipped.",
            },
            "page_analysis": request.signals.model_dump(),
        }

    url = sanitize_url_for_analysis(original_url)
    if not url:
        raise HTTPException(status_code=422, detail="Invalid URL.")

    prediction = url_phishing_model.predict(url)
    scoring_features, _ = risk_features_for_url(url, prediction["features"])
    domain_intelligence = get_domain_intelligence(url)

    # Convert validated signals to a dictionary for the risk engine.
    page_analysis = request.signals.model_dump()
    scoring_page_analysis, search_context = page_signals_for_risk(url, page_analysis)
    brand_evidence = detect_brand_mismatches(page_analysis.get("brand_claims", []), url)

    risk = calculate_security_risk(
        prediction,
        domain_intelligence=domain_intelligence,
        page_analysis=scoring_page_analysis,
        brand_mismatch_evidence=brand_evidence,
        scoring_features=scoring_features,
    )

    return {
        "url": url,
        "allowed": risk["allowed"],
        "risk_level": risk["risk_level"],
        "risk_points": risk["risk_points"],
        "reasons": risk["reasons"],
        "phishing_probability": prediction["phishing_probability"],
        "domain_intelligence": domain_intelligence,
        "brand_mismatch_evidence": brand_evidence,
        "page_analysis": page_analysis,
        "search_context": search_context,
    }
