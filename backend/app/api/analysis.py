from fastapi import APIRouter
from pydantic import BaseModel, HttpUrl

from app.services.url_analyzer import analyze_url


router = APIRouter(
    prefix="/api/analyze",
    tags=["Analysis"],
)


class URLAnalysisRequest(BaseModel):
    url: HttpUrl


@router.post("/url")
def analyze_url_endpoint(request: URLAnalysisRequest):

    result = analyze_url(str(request.url))

    return {
        "success": True,
        "analysis": result,
    }