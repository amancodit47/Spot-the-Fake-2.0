from fastapi import APIRouter
from pydantic import BaseModel, Field, HttpUrl

from app.services.domain_intelligence import get_domain_intelligence
from app.services.risk_engine import calculate_security_risk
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


class PageAnalysisRequest(BaseModel):
    url: HttpUrl
    signals: PageSignals


@router.post("/analyze-page")
def analyze_page_endpoint(request: PageAnalysisRequest):
    url = str(request.url)

    prediction = url_phishing_model.predict(url)
    domain_intelligence = get_domain_intelligence(url)

    # Convert validated signals to a dictionary for the risk engine.
    page_analysis = request.signals.model_dump()

    risk = calculate_security_risk(
        prediction,
        domain_intelligence=domain_intelligence,
        page_analysis=page_analysis,
    )

    return {
        "url": url,
        "allowed": risk["allowed"],
        "risk_level": risk["risk_level"],
        "risk_points": risk["risk_points"],
        "reasons": risk["reasons"],
        "phishing_probability": prediction["phishing_probability"],
        "domain_intelligence": domain_intelligence,
        "page_analysis": page_analysis,
    }