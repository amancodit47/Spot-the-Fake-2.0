"""Security, privacy, SSRF, upload validation, and RBAC guardrails for Spot the Fake 2.0."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Iterable
from urllib.parse import urlsplit

from fastapi import HTTPException

from app.services.url_policy import classify_destination


MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_LOG_ENTRIES = 1000
MAX_TRANSACTION_ENTRIES = 1000

_PAN_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SENSITIVE_FIELD_PATTERN = re.compile(
    r"\b(otp|cvv|cvc|pin|password|passcode|mpin|atm\s*pin)\b\s*[:=]?\s*([^\s,;]{2,32})",
    re.IGNORECASE,
)
_PROMPT_INJECTION_PATTERN = re.compile(
    r"(?i)\b(ignore\s+(?:all\s+)?previous\s+instructions|system\s+prompt|you\s+are\s+now|disregard\s+rules|"
    r"execute\s+command|override\s+security|reveal\s+api\s+key|bypass\s+approval)\b"
)

_IMAGE_MAGIC = (
    ("image/png", b"\x89PNG\r\n\x1a\n"),
    ("image/jpeg", b"\xff\xd8\xff"),
    ("image/webp", b"RIFF"),
)


def validate_public_fetch_url(url: str) -> str:
    """Block SSRF against loopback, RFC1918, link-local, metadata endpoints, and ULA."""
    classification = classify_destination(url)
    if classification != "public":
        raise ValueError(
            f"Destination rejected by SSRF policy (classification={classification})."
        )
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if host in {"metadata.google.internal", "metadata", "169.254.169.254"}:
        raise ValueError("Cloud metadata endpoints are strictly forbidden.")
    return url


def redact_financial_pii(text: str) -> str:
    """Mask card numbers, OTPs, CVVs, PINs, and passwords before persistence or LLM use."""
    if not text:
        return ""
    masked = _SENSITIVE_FIELD_PATTERN.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    masked = _PAN_PATTERN.sub("[REDACTED_PAN]", masked)
    return masked


def sanitize_untrusted_text(text: str, max_length: int = 8000) -> str:
    """Sanitize untrusted content (emails, web pages, OCR) against prompt injection and PII leaks."""
    if not text:
        return ""
    cleaned = redact_financial_pii(text[:max_length])
    cleaned = _PROMPT_INJECTION_PATTERN.sub("[FILTERED_DIRECTIVE]", cleaned)
    return cleaned.strip()


def decode_and_validate_image_base64(image_b64: str, max_bytes: int = MAX_IMAGE_BYTES) -> tuple[bytes, str]:
    """Decode base64 image payload and verify magic bytes (PNG/JPEG/WebP)."""
    raw_b64 = image_b64.strip()
    if raw_b64.startswith("data:"):
        header, _, payload = raw_b64.partition(",")
        if ";base64" not in header.lower():
            raise ValueError("Data URI image must be base64-encoded.")
        raw_b64 = payload

    # Quick pre-decode bound check
    if len(raw_b64) > (max_bytes * 4 // 3) + 64:
        raise ValueError(f"Image payload exceeds {max_bytes // (1024 * 1024)} MB limit.")

    try:
        data = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 image encoding.") from exc

    if not data or len(data) > max_bytes:
        raise ValueError(f"Image size must be between 1 byte and {max_bytes // (1024 * 1024)} MB.")

    mime = detect_image_mime(data)
    if not mime:
        raise ValueError("Unsupported image format. Only PNG, JPEG, and WebP are permitted.")
    return data, mime


def detect_image_mime(data: bytes) -> str | None:
    for mime, signature in _IMAGE_MAGIC:
        if mime == "image/webp":
            if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
                return mime
        elif data.startswith(signature):
            return mime
    return None


def sha256_hex(value: bytes | str) -> str:
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def resolve_user_role(user: dict | None) -> str:
    """Resolve RBAC role; legacy single-account operators default to admin."""
    if not user:
        return "anonymous"
    role = str(user.get("role", "admin")).strip().lower()
    if role in {"admin", "analyst", "viewer"}:
        return role
    return "analyst"


def require_role(user: dict, allowed_roles: Iterable[str]) -> str:
    role = resolve_user_role(user)
    if role not in set(allowed_roles):
        raise HTTPException(
            status_code=403,
            detail=f"Role '{role}' is not authorized for this security operation.",
        )
    return role
