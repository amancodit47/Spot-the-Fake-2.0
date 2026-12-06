import logging
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from fastapi.responses import JSONResponse
from starlette.responses import JSONResponse as StarletteJSONResponse

logger = logging.getLogger("uvicorn.error")
ENV_FILE_PATH = (Path(__file__).resolve().parents[2] / ".env").resolve()
ENV_FILE_LOADED = load_dotenv(ENV_FILE_PATH)

from app.api.analysis import router as analysis_router
from app.api.precheck import router as precheck_router
from app.api.page_analysis import router as page_analysis_router
from app.api.auth import router as auth_router
from app.api.security_events import router as security_events_router
from app.api.threat_cache import router as threat_cache_router
from app.api.v2.multimodal import router as v2_multimodal_router
from app.api.v2.agents import router as v2_agents_router
from app.api.v2.intelligence import router as v2_intelligence_router
from app.api.v2.fraud import router as v2_fraud_router
from app.api.v2.incidents import router as v2_incidents_router
from app.api.v2.assistant import router as v2_assistant_router
from app.services.authentication import allowed_origins, authentication_ready, configure_auth_store
from ml.inference.url_model import MODEL_PATH, url_phishing_model

app = FastAPI(
    title="Spot the Fake 2.0 API",
    description="GAAI-MMIS Powered Enterprise & Financial Cybersecurity Intelligence Platform",
    version="2.0.0",
)


class SecurityEventBodyLimitMiddleware:
    """Reject oversized extension outcome bodies before JSON validation."""

    def __init__(self, app, max_bytes: int = 1024):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        path_limits = {
            "/api/v1/security-events/outcomes": 1024,
            "/api/v1/threat-cache/sync": 256 * 1024,
        }
        max_bytes = path_limits.get(scope.get("path"))
        if max_bytes is None:
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        try:
            if int(headers.get(b"content-length", b"0")) > max_bytes:
                await StarletteJSONResponse({"detail": "Request body is too large."}, status_code=413)(scope, receive, send)
                return
        except ValueError:
            await StarletteJSONResponse({"detail": "Invalid request length."}, status_code=400)(scope, receive, send)
            return

        chunks = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.extend(message.get("body", b""))
            if len(chunks) > max_bytes:
                await StarletteJSONResponse({"detail": "Request body is too large."}, status_code=413)(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


app.add_middleware(SecurityEventBodyLimitMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(allowed_origins()),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Accept", "Authorization", "Content-Type", "X-CSRF-Token"],
)


app.include_router(analysis_router)
app.include_router(precheck_router)
app.include_router(page_analysis_router)
app.include_router(auth_router)
app.include_router(security_events_router)
app.include_router(threat_cache_router)
app.include_router(v2_multimodal_router)
app.include_router(v2_agents_router)
app.include_router(v2_intelligence_router)
app.include_router(v2_fraud_router)
app.include_router(v2_incidents_router)
app.include_router(v2_assistant_router)


@app.exception_handler(RequestValidationError)
async def sanitized_auth_validation_errors(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/api/v1/auth/"):
        errors = [{key: value for key, value in error.items() if key not in {"input", "ctx"}} for error in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})
    return await request_validation_exception_handler(request, exc)


@app.on_event("startup")
def startup_auth_storage():
    if os.getenv("APP_ENV", "development").lower() == "development":
        logger.info(
            "auth_startup pid=%s env_path=%s env_exists=%s dotenv_loaded=%s "
            "cors_setting_present=%s allowed_origins=%s",
            os.getpid(),
            ENV_FILE_PATH,
            ENV_FILE_PATH.is_file(),
            ENV_FILE_LOADED,
            bool(os.getenv("CORS_ALLOWED_ORIGINS", "").strip()),
            sorted(allowed_origins()),
        )
    # Detection remains available if MongoDB is not configured; authenticated
    # routes return 503 and /ready reports the dependency as unavailable.
    configure_auth_store()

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


@app.get("/ready")
def ready():
    database_ready = authentication_ready()
    model_ready = MODEL_PATH.is_file() and url_phishing_model is not None
    status = "ready" if database_ready and model_ready else "not_ready"
    checks = {"authentication_database": database_ready, "phishing_model": model_ready}
    if status != "ready":
        raise HTTPException(status_code=503, detail={"status": status, "checks": checks})
    return {"status": status, "checks": checks}
