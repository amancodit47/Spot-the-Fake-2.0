from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.analysis import router as analysis_router
from app.api.precheck import router as precheck_router
from app.api.page_analysis import router as page_analysis_router

app = FastAPI(
    title="Spot the Fake API",
    description="Multimodal AI-powered fraud detection system",
    version="2.0.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.include_router(analysis_router)
app.include_router(precheck_router)
app.include_router(page_analysis_router)

@app.get("/")
def root():
    return {
        "name": "Spot the Fake",
        "status": "online",
        "version": "2.0.0",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }