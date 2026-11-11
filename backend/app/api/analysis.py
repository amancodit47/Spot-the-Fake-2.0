from fastapi import APIRouter
from pydantic import BaseModel, HttpUrl

from app.services.url_analyzer import analyze_url
from app.services.url_policy import is_trusted_loopback_url
from app.services.url_privacy import sanitize_url_for_analysis
from fastapi import HTTPException


router = APIRouter(
    prefix="/api/analyze",
    tags=["Analysis"],
)


class URLAnalysisRequest(BaseModel):
    url: HttpUrl


@router.post("/url")
def analyze_url_endpoint(request: URLAnalysisRequest):
    original_url = str(request.url)
    if is_trusted_loopback_url(original_url):
        return {
            "success": True,
            "analysis": {
                "url": str(request.url),
                "risk_score": 0.0,
                "risk_level": "LOW",
                "features": {},
            },
        }

    safe_url = sanitize_url_for_analysis(original_url)
    if not safe_url:
        raise HTTPException(status_code=422, detail="Invalid URL.")

    result = analyze_url(safe_url)

    return {
        "success": True,
        "analysis": result,
    }
