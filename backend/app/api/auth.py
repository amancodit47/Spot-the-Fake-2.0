"""Account authentication routes. Detection routes remain independently callable."""

from __future__ import annotations

import os
import re
import secrets
import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from app.services.authentication import (
    AuthStoreUnavailable,
    auth_cookie_secure,
    clear_session_cookies,
    create_access_token,
    enforce_rate_limit,
    get_auth_store,
    hash_password,
    hash_refresh_token,
    issue_session,
    new_refresh_token,
    public_user,
    require_authenticated_user,
    refresh_ttl_seconds,
    set_session_cookies,
    validate_csrf,
    validate_request_origin,
    verify_password,
    verify_unknown_account_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=72)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_PATTERN.fullmatch(normalized):
            raise ValueError("Enter a valid email address.")
        return normalized

    @field_validator("password")
    @classmethod
    def validate_password_size(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must be at most 72 UTF-8 bytes.")
        if not value.strip():
            raise ValueError("Password cannot be blank.")
        return value


class ExtensionRefresh(BaseModel):
    refresh_token: str = Field(min_length=32, max_length=256)


class RegistrationRequest(Credentials):
    registration_key: str | None = Field(default=None, max_length=256)


def _unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail="Authentication service is unavailable.")


def _registration_configuration() -> tuple[bool, str | None]:
    explicit = os.getenv("AUTH_REGISTRATION_ENABLED")
    if explicit is not None:
        enabled = explicit.strip().lower() in {"1", "true", "yes", "on"}
        if not enabled:
            return False, None
        key = os.getenv("AUTH_REGISTRATION_KEY", "")
        if len(key.encode("utf-8")) < 32:
            raise HTTPException(status_code=503, detail="Registration is unavailable because its key is not securely configured.")
        return True, key

    if os.getenv("APP_ENV", "development").lower() == "production":
        return False, None

    key = os.getenv("AUTH_REGISTRATION_KEY", "")
    if key:
        if len(key.encode("utf-8")) < 32:
            raise HTTPException(status_code=503, detail="Registration is unavailable because its key is not securely configured.")
        return True, key
    return True, None


def _create_account_session(user: dict, response: Response) -> dict:
    access, refresh, _session_id, ttl = issue_session(user)
    csrf = secrets.token_urlsafe(32)
    set_session_cookies(response, access, refresh, csrf)
    return {"user": public_user(user), "csrf_token": csrf, "access_expires_in": ttl}


def _create_extension_session(user: dict) -> dict:
    access, refresh, _session_id, ttl = issue_session(user)
    return {"user": public_user(user), "access_token": access, "refresh_token": refresh, "token_type": "Bearer", "access_expires_in": ttl}


def _authenticate(credentials: Credentials, request: Request, purpose: str) -> dict:
    validate_request_origin(request)
    enforce_rate_limit(request, credentials.email, purpose)
    user = get_auth_store().find_user_by_email(credentials.email)
    valid = verify_password(credentials.password, user["password_hash"]) if user else False
    if not user:
        verify_unknown_account_password(credentials.password)
    if not user or user.get("disabled") or not valid:
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    return user


@router.get("/config")
def auth_config():
    try:
        enabled, expected_key = _registration_configuration()
    except HTTPException:
        enabled, expected_key = False, None
    return {
        "registration_enabled": enabled,
        "registration_key_required": expected_key is not None,
        "min_password_length": 8,
    }


@router.get("/csrf")
def csrf_bootstrap(response: Response):
    token = secrets.token_urlsafe(32)
    response.set_cookie("stf_csrf", token, max_age=refresh_ttl_seconds(), httponly=False,
                        secure=auth_cookie_secure(),
                        samesite="lax", path="/")
    return {"csrf_token": token}


@router.post("/register", status_code=201)
def register(credentials: RegistrationRequest, request: Request, response: Response):
    try:
        registration_enabled, expected_key = _registration_configuration()
        if not registration_enabled:
            raise HTTPException(status_code=403, detail="Registration is unavailable.")
        validate_request_origin(request)
        enforce_rate_limit(request, credentials.email, "register")
        if expected_key is not None:
            provided = (credentials.registration_key or "").encode("utf-8")
            if not hmac.compare_digest(provided, expected_key.encode("utf-8")):
                raise HTTPException(status_code=403, detail="Registration is unavailable or the registration code is invalid.")
        default_single = "true" if os.getenv("APP_ENV", "development").lower() == "production" else "false"
        single_account = os.getenv("AUTH_SINGLE_ACCOUNT", default_single).strip().lower() in {"1", "true", "yes", "on"}
        user = get_auth_store().create_user(
            credentials.email,
            hash_password(credentials.password),
            single_account,
        )
        return _create_account_session(user, response)
    except ValueError as exc:
        if str(exc) == "account_exists":
            raise HTTPException(status_code=409, detail="An account already exists or the single-account registration slot is used.") from exc
        raise
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc


@router.post("/login")
def login(credentials: Credentials, request: Request, response: Response):
    try:
        user = _authenticate(credentials, request, "login")
        return _create_account_session(user, response)
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc


@router.post("/extension/login")
def extension_login(credentials: Credentials, request: Request):
    try:
        user = _authenticate(credentials, request, "login")
        return _create_extension_session(user)
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc


def _rotate(old_refresh_token: str) -> tuple[dict, str, str, int]:
    store = get_auth_store()
    next_refresh = new_refresh_token()
    session = store.rotate_refresh(hash_refresh_token(old_refresh_token), hash_refresh_token(next_refresh))
    if not session:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    user = store.find_user_by_id(session["user_id"])
    if not user or user.get("disabled"):
        store.revoke_session(session["_id"], session["user_id"])
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    access, ttl = create_access_token(str(user["_id"]), session["_id"])
    return user, access, next_refresh, ttl


@router.post("/refresh")
def refresh(request: Request, response: Response, payload: ExtensionRefresh | None = None):
    try:
        if payload is not None:
            validate_request_origin(request)
            user, access, next_refresh, ttl = _rotate(payload.refresh_token)
            return {"user": public_user(user), "access_token": access, "refresh_token": next_refresh, "token_type": "Bearer", "access_expires_in": ttl}
        validate_csrf(request)
        old_refresh = request.cookies.get("stf_refresh")
        if not old_refresh:
            raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
        user, access, next_refresh, ttl = _rotate(old_refresh)
        csrf = secrets.token_urlsafe(32)
        set_session_cookies(response, access, next_refresh, csrf)
        return {"user": public_user(user), "csrf_token": csrf, "access_expires_in": ttl}
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc


@router.get("/me")
def me(user: dict = Depends(require_authenticated_user)):
    return {"user": public_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response, user: dict = Depends(require_authenticated_user)):
    try:
        claims = request.state.auth_claims
        get_auth_store().revoke_session(claims["sid"], str(user["_id"]))
        clear_session_cookies(response)
        return {"success": True}
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc


@router.post("/extension/logout")
def extension_logout(payload: ExtensionRefresh, request: Request):
    try:
        validate_request_origin(request)
        get_auth_store().revoke_by_refresh_hash(hash_refresh_token(payload.refresh_token))
        return {"success": True}
    except AuthStoreUnavailable as exc:
        raise _unavailable() from exc
