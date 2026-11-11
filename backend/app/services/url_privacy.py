import re
from urllib.parse import unquote, urlsplit, urlunsplit


SENSITIVE_QUERY_KEY = re.compile(
    r"(?:token|secret|session|auth|password|passwd|credential|csrf|nonce|signature|^sig$|^key$|^code$|^state$|email|phone|mobile|address|birth|dob|ssn|zip|postal|customer|account|user(?:name|id)?|member|profile)",
    re.IGNORECASE,
)
EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", re.IGNORECASE)
UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.IGNORECASE)
JWT = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$")
SUSPICIOUS_TERMS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "password",
    "passwd", "account", "secure", "security", "update", "confirm", "confirmation",
    "payment", "pay", "bank", "banking", "wallet", "crypto", "credential",
    "credentials", "recover", "recovery", "unlock", "suspend", "suspended",
    "reward", "prize", "bonus", "urgent",
)


def _looks_opaque(value: str) -> bool:
    decoded = unquote(value)
    if EMAIL.fullmatch(decoded) or UUID.fullmatch(decoded) or JWT.fullmatch(decoded):
        return True
    return len(decoded) >= 24 and re.fullmatch(r"[a-z0-9_-]+", decoded, re.IGNORECASE) is not None and len(set(decoded.lower())) >= 8


def _mask_shape(value: str) -> str:
    hex_runs = list(re.finditer(r"0x[0-9a-f]+", value, re.IGNORECASE))
    encoded_runs = list(re.finditer(r"%[0-9a-f]{2}", value, re.IGNORECASE))
    def mask_percent(match: re.Match[str]) -> str:
        return "%" + re.sub(r"[a-f]", "a", re.sub(r"[0-9]", "0", match.group(1), flags=re.IGNORECASE), flags=re.IGNORECASE)

    masked = re.sub(r"%([0-9a-f]{2})", mask_percent, value, flags=re.IGNORECASE)
    masked = re.sub(r"[0-9]", "0", re.sub(r"[a-z]", "x", masked, flags=re.IGNORECASE))
    for match in hex_runs:
        safe_hex = "0x" + re.sub(r"[0-9]", "0", re.sub(r"[a-f]", "a", match.group(0)[2:], flags=re.IGNORECASE), flags=re.IGNORECASE)
        masked = masked[:match.start()] + safe_hex + masked[match.end():]
    for match in encoded_runs:
        safe_encoded = "%" + re.sub(r"[0-9]", "0", re.sub(r"[a-f]", "a", match.group(0)[1:], flags=re.IGNORECASE), flags=re.IGNORECASE)
        masked = masked[:match.start()] + safe_encoded + masked[match.end():]
    return masked


def _mask_preserving_security_terms(value: str) -> str:
    terms = sorted(SUSPICIOUS_TERMS, key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(term) for term in terms), re.IGNORECASE)
    output = []
    cursor = 0
    for match in pattern.finditer(value):
        output.append(_mask_shape(value[cursor:match.start()]))
        output.append(match.group(0).lower())
        cursor = match.end()
    output.append(_mask_shape(value[cursor:]))
    return "".join(output)


def sanitize_url_for_analysis(value: str) -> str | None:
    """Remove credentials, fragments, common PII and opaque tokens before remote inference."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host + (f":{parsed.port}" if parsed.port else "")

        safe_path = []
        for segment in parsed.path.split("/"):
            if _looks_opaque(segment):
                safe_path.append(_mask_preserving_security_terms(segment))
            else:
                safe_path.append(segment)
        path = "/".join(safe_path)

        query_parts = []
        for part in parsed.query.split("&") if parsed.query else []:
            key, separator, item_value = part.partition("=")
            decoded_key = unquote(key.replace("+", " "))
            if separator and (SENSITIVE_QUERY_KEY.search(decoded_key) or _looks_opaque(item_value)):
                item_value = _mask_preserving_security_terms(item_value)
                query_parts.append(f"{key}={item_value}")
            else:
                query_parts.append(part)
        return urlunsplit((parsed.scheme.lower(), netloc, path, "&".join(query_parts), ""))
    except (UnicodeError, ValueError):
        return None
