from fastapi import APIRouter
from pydantic import BaseModel, HttpUrl

from ml.inference.url_model import url_phishing_model
from app.services.risk_engine import calculate_security_risk
from app.services.domain_intelligence import (
    get_domain_intelligence,
)

router = APIRouter(
    prefix="/api/v1",
    tags=["Precheck"],
)


class PrecheckRequest(BaseModel):
    url: HttpUrl


@router.post("/precheck")
def precheck(request: PrecheckRequest):
    url = str(request.url)

    # ML prediction
    prediction = url_phishing_model.predict(url)

    # Domain intelligence
    domain_intelligence = get_domain_intelligence(url)

    # Combined security decision
    risk = calculate_security_risk(
        prediction,
        domain_intelligence,
    )

    return {
        "allowed": risk["allowed"],
        "risk_score": prediction["phishing_probability"],
        "risk_level": risk["risk_level"],
        "risk_points": risk["risk_points"],
        "reasons": risk["reasons"],
        "phishing_probability": prediction["phishing_probability"],
        "legitimate_probability": prediction["legitimate_probability"],
        "features": prediction["features"],
        "domain_intelligence": domain_intelligence,
    }