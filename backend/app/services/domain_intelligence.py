import json
from collections import OrderedDict
from concurrent.futures import Future
from datetime import datetime, timezone
from threading import Lock
from time import monotonic
from typing import Dict

import httpx
import tldextract

from app.services.url_policy import is_trusted_loopback_url


_TLD_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)
_RDAP_CACHE_TTL_SECONDS = 6 * 60 * 60
_RDAP_FAILURE_TTL_SECONDS = 60
_RDAP_CACHE_MAX_ENTRIES = 1024
_RDAP_RESPONSE_MAX_BYTES = 1_000_000
_rdap_cache: OrderedDict[str, tuple[float, Dict]] = OrderedDict()
_rdap_inflight: dict[str, Future] = {}
_rdap_cache_lock = Lock()


def get_registered_domain(url: str) -> str:
    extracted = _TLD_EXTRACTOR(url)
    if not extracted.domain or not extracted.suffix:
        return ""
    return f"{extracted.domain}.{extracted.suffix}".lower()


def _unknown_domain(domain: str, error: str) -> Dict:
    return {
        "domain": domain,
        "registration_available": False,
        "registration_date": None,
        "domain_age_days": None,
        "domain_age_risk": "UNKNOWN",
        "lookup_error": error,
    }


def get_domain_intelligence(url: str) -> Dict:
    if is_trusted_loopback_url(url):
        from urllib.parse import urlsplit
        hostname = urlsplit(url).hostname or "localhost"
        return _unknown_domain(hostname, "Loopback destination; RDAP lookup skipped.")

    domain = get_registered_domain(url)
    if not domain:
        return _unknown_domain("", "Could not extract registered domain.")

    owner = False
    with _rdap_cache_lock:
        now = monotonic()
        cached = _rdap_cache.get(domain)
        if cached and cached[0] > now:
            _rdap_cache.move_to_end(domain)
            return dict(cached[1])
        if cached:
            _rdap_cache.pop(domain, None)

        future = _rdap_inflight.get(domain)
        if future is None:
            future = Future()
            _rdap_inflight[domain] = future
            owner = True

    if not owner:
        return dict(future.result())

    try:
        result = _fetch_domain_intelligence(domain)
    except Exception:
        result = _unknown_domain(domain, "RDAP lookup failed.")

    ttl = _RDAP_CACHE_TTL_SECONDS if result.get("registration_available") else _RDAP_FAILURE_TTL_SECONDS
    with _rdap_cache_lock:
        _rdap_cache[domain] = (monotonic() + ttl, dict(result))
        _rdap_cache.move_to_end(domain)
        while len(_rdap_cache) > _RDAP_CACHE_MAX_ENTRIES:
            _rdap_cache.popitem(last=False)
        _rdap_inflight.pop(domain, None)
        future.set_result(dict(result))
    return result


def _fetch_domain_intelligence(domain: str) -> Dict:
    rdap_url = f"https://rdap.org/domain/{domain}"
    try:
        with httpx.Client(timeout=5.0, follow_redirects=False) as client:
            with client.stream("GET", rdap_url) as response:
                if 300 <= response.status_code < 400:
                    return _unknown_domain(domain, "RDAP redirect not followed for safety.")
                if response.status_code != 200:
                    return _unknown_domain(domain, f"RDAP lookup returned HTTP {response.status_code}.")

                content = bytearray()
                for chunk in response.iter_bytes():
                    content.extend(chunk)
                    if len(content) > _RDAP_RESPONSE_MAX_BYTES:
                        return _unknown_domain(domain, "RDAP response exceeded the size limit.")
                data = json.loads(content)

        registration_date = next((
            event.get("eventDate")
            for event in data.get("events", [])
            if event.get("eventAction") == "registration" and isinstance(event.get("eventDate"), str)
        ), None)
        if not registration_date:
            return _unknown_domain(domain, "Registration date not available.")

        registered_at = datetime.fromisoformat(registration_date.replace("Z", "+00:00"))
        if registered_at.tzinfo is None:
            return _unknown_domain(domain, "Registration date has no timezone.")
        age_days = max(0, (datetime.now(timezone.utc) - registered_at).days)
        age_risk = "HIGH" if age_days < 30 else "MEDIUM" if age_days < 90 else "LOW"
        return {
            "domain": domain,
            "registration_available": True,
            "registration_date": registration_date,
            "domain_age_days": age_days,
            "domain_age_risk": age_risk,
            "lookup_error": None,
        }
    except Exception as exc:
        error_name = type(exc).__name__
        return _unknown_domain(domain, f"RDAP lookup failed ({error_name}).")
