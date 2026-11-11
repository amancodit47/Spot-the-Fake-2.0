"""Authenticated synchronization and dashboard views of extension cache metadata."""

from datetime import datetime
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.services.authentication import AuthStoreUnavailable, require_authenticated_user, validate_request_origin
from app.services.security_events import SecurityEventStoreUnavailable
from app.services.threat_cache import get_threat_cache_repository

router = APIRouter(prefix="/api/v1/threat-cache", tags=["Threat Cache"])


class CacheSyncEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cache_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    scan_reference: str = Field(min_length=40, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    kind: Literal["url", "domain"]


class CacheSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entries: list[CacheSyncEntry] = Field(max_length=1000)

    @model_validator(mode="after")
    def unique_cache_ids(self):
        ids = [entry.cache_id for entry in self.entries]
        if len(ids) != len(set(ids)):
            raise ValueError("Cache entry identifiers must be unique.")
        return self


class CacheEntryResponse(BaseModel):
    cache_id: str
    hostname: str = Field(min_length=1, max_length=253)
    category: Literal["phishing", "malicious_domain"]
    risk_level: Literal["HIGH"]
    kind: Literal["url", "domain"]
    created_at: datetime
    expires_at: datetime
    status: Literal["active", "expired"]


class CachePageResponse(BaseModel):
    items: list[CacheEntryResponse]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)


def _repository():
    try:
        return get_threat_cache_repository()
    except (SecurityEventStoreUnavailable, AuthStoreUnavailable) as exc:
        raise HTTPException(status_code=503, detail="Threat cache storage is unavailable.") from exc


@router.post("/sync")
def sync_extension_cache(
    payload: CacheSyncRequest,
    request: Request,
    user: dict = Depends(require_authenticated_user),
):
    if getattr(request.state, "auth_transport", None) != "bearer":
        raise HTTPException(status_code=403, detail="Threat cache sync requires an extension session.")
    validate_request_origin(request)
    try:
        entries = [entry.model_dump() for entry in payload.entries]
        return _repository().sync_entries(str(user["_id"]), entries)
    except SecurityEventStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Threat cache storage is unavailable.") from exc


@router.get("", response_model=CachePageResponse)
def list_threat_cache(
    status: Literal["active", "expired"] | None = None,
    category: Literal["phishing", "malicious_domain"] | None = None,
    risk_level: Literal["HIGH"] | None = None,
    page: int = Query(default=1, ge=1, le=1000000),
    page_size: int = Query(default=20, ge=1, le=100),
    user: dict = Depends(require_authenticated_user),
):
    try:
        result = _repository().list_entries(
            str(user["_id"]), page, page_size, status, category, risk_level
        )
        now = datetime.now().astimezone()
        for item in result["items"]:
            item["status"] = "active" if item["expires_at"] > now else "expired"
        return {**result, "page": page, "page_size": page_size}
    except SecurityEventStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Threat cache storage is unavailable.") from exc


@router.delete("/{cache_id}")
def delete_threat_cache_entry(
    cache_id: str,
    user: dict = Depends(require_authenticated_user),
):
    if not re.fullmatch(r"[0-9a-f]{64}", cache_id):
        raise HTTPException(status_code=422, detail="Invalid cache entry identifier.")
    try:
        return {"deleted": _repository().delete_entry(str(user["_id"]), cache_id)}
    except SecurityEventStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Threat cache storage is unavailable.") from exc


@router.delete("")
def clear_threat_cache(user: dict = Depends(require_authenticated_user)):
    try:
        return {"deleted": _repository().clear_user(str(user["_id"]))}
    except SecurityEventStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Threat cache storage is unavailable.") from exc
