"""Modular external + local Threat Intelligence adapters with rate limiting, TTL caching, and graceful degradation."""

from __future__ import annotations

import base64
import ipaddress
import os
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.services.domain_intelligence import get_registered_domain
from app.services.security_controls import validate_public_fetch_url
from app.services.v2_store import gaai_repository, utc_now_iso


_CACHE_TTL_SECONDS = 900
_CACHE_MAX_ENTRIES = 512


class _RateLimiter:
    def __init__(self, max_calls: int = 30, window_seconds: int = 60):
        self._max_calls = max_calls
        self._window = window_seconds
        self._calls: list[float] = []
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        with self._lock:
            self._calls = [t for t in self._calls if now - t < self._window]
            if len(self._calls) >= self._max_calls:
                return False
            self._calls.append(now)
            return True


class ThreatIntelHub:
    def __init__(self):
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._cache_lock = threading.Lock()
        self._limiters: dict[str, _RateLimiter] = {
            "virustotal": _RateLimiter(15, 60),
            "urlhaus": _RateLimiter(30, 60),
            "phishtank": _RateLimiter(20, 60),
            "google_safe_browsing": _RateLimiter(30, 60),
            "abuseipdb": _RateLimiter(20, 60),
            "alienvault_otx": _RateLimiter(20, 60),
        }

    def provider_status(self) -> list[dict[str, Any]]:
        specs = [
            ("virustotal", "VirusTotal", "VIRUSTOTAL_API_KEY", "URL and domain reputation"),
            ("urlhaus", "URLhaus (abuse.ch)", "URLHAUS_AUTH_KEY", "Malicious URL feed"),
            ("phishtank", "PhishTank", "PHISHTANK_API_KEY", "Community phishing verification"),
            ("google_safe_browsing", "Google Safe Browsing", "GOOGLE_SAFE_BROWSING_API_KEY", "Unsafe URL lookup"),
            ("abuseipdb", "AbuseIPDB", "ABUSEIPDB_API_KEY", "IP abuse reputation"),
            ("alienvault_otx", "AlienVault OTX", "OTX_API_KEY", "Open Threat Exchange pulses"),
            ("mitre_attack", "MITRE ATT&CK (Local)", None, "Adversarial technique classification"),
            ("internal_ioc_store", "Spot the Fake IOC Store", None, "Historical internal threat indicator correlation"),
        ]
        statuses = []
        for pid, name, env_var, purpose in specs:
            if env_var is None:
                configured = True
                mode = "local_always_on"
            else:
                configured = bool(os.getenv(env_var, "").strip())
                mode = "api_configured" if configured else "standby_no_key"
            statuses.append({
                "provider_id": pid,
                "name": name,
                "configured": configured,
                "mode": mode,
                "purpose": purpose,
            })
        return statuses

    def lookup_indicator(self, indicator: str, indicator_type: str = "auto") -> dict[str, Any]:
        clean = indicator.strip()
        resolved_type = self._detect_type(clean, indicator_type)
        cache_key = f"{resolved_type}:{clean.lower()}"

        with self._cache_lock:
            cached = self._cache.get(cache_key)
            if cached and cached[0] > time.monotonic():
                self._cache.move_to_end(cache_key)
                return {**cached[1], "cached": True}

        if resolved_type == "url":
            validate_public_fetch_url(clean)

        provider_results: list[dict[str, Any]] = []
        threat_hits = 0

        # 1. Internal historical IOC store (always available)
        domain = get_registered_domain(clean) if resolved_type == "url" else (clean.lower() if resolved_type == "domain" else "")
        internal_hit = gaai_repository.find_one("threat_indicators", "indicator_key", clean.lower())
        if not internal_hit and domain:
            internal_hit = gaai_repository.find_one("threat_indicators", "indicator_key", domain)
        if internal_hit:
            provider_results.append({
                "provider": "internal_ioc_store",
                "status": "hit",
                "malicious": internal_hit.get("severity") in {"High", "Critical"},
                "sightings": internal_hit.get("sightings", 1),
                "severity": internal_hit.get("severity", "Medium"),
            })
            if internal_hit.get("severity") in {"High", "Critical"}:
                threat_hits += 1

        # 2. Optional external providers (gracefully skipped when keys unconfigured)
        for adapter in (
            self._query_virustotal,
            self._query_urlhaus,
            self._query_google_safe_browsing,
            self._query_abuseipdb,
            self._query_otx,
        ):
            res = adapter(clean, resolved_type, domain)
            if res is not None:
                provider_results.append(res)
                if res.get("malicious"):
                    threat_hits += 1

        reputation_score = min(100.0, threat_hits * 35.0)
        summary = {
            "indicator": clean,
            "indicator_type": resolved_type,
            "domain": domain or None,
            "reputation_score": reputation_score,
            "malicious_hit_count": threat_hits,
            "providers_queried": [p["provider"] for p in provider_results],
            "provider_results": provider_results,
            "cached": False,
            "checked_at": utc_now_iso(),
        }

        with self._cache_lock:
            self._cache[cache_key] = (time.monotonic() + _CACHE_TTL_SECONDS, summary)
            self._cache.move_to_end(cache_key)
            while len(self._cache) > _CACHE_MAX_ENTRIES:
                self._cache.popitem(last=False)

        return summary

    def record_indicator(
        self,
        indicator: str,
        indicator_type: str,
        severity: str,
        source: str,
        brands: list[str] | None = None,
        mitre_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        key = indicator.strip().lower()
        existing = gaai_repository.find_one("threat_indicators", "indicator_key", key)
        sightings = int(existing.get("sightings", 0)) + 1 if existing else 1
        doc = {
            "indicator_key": key,
            "indicator": indicator.strip(),
            "indicator_type": indicator_type,
            "severity": severity,
            "source": source,
            "sightings": sightings,
            "impersonated_brands": sorted(set((existing.get("impersonated_brands", []) if existing else []) + (brands or []))),
            "mitre_techniques": sorted(set((existing.get("mitre_techniques", []) if existing else []) + (mitre_ids or []))),
            "last_seen_at": utc_now_iso(),
        }
        return gaai_repository.upsert("threat_indicators", "indicator_key", key, doc)

    @staticmethod
    def _detect_type(indicator: str, hint: str) -> str:
        if hint != "auto":
            return hint
        if indicator.lower().startswith(("http://", "https://")):
            return "url"
        try:
            ipaddress.ip_address(indicator)
            return "ip"
        except ValueError:
            return "domain"

    def _query_virustotal(self, indicator: str, ind_type: str, domain: str) -> dict[str, Any] | None:
        key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        if not key or not self._limiters["virustotal"].allow():
            return None
        try:
            headers = {"x-apikey": key}
            if ind_type == "url":
                url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
                endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            elif ind_type == "ip":
                endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
            else:
                endpoint = f"https://www.virustotal.com/api/v3/domains/{domain or indicator}"
            with httpx.Client(timeout=3.5) as client:
                resp = client.get(endpoint, headers=headers)
            if resp.status_code != 200:
                return {"provider": "virustotal", "status": f"http_{resp.status_code}", "malicious": False}
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            return {"provider": "virustotal", "status": "ok", "malicious": malicious >= 2, "stats": stats}
        except Exception:
            return {"provider": "virustotal", "status": "unavailable", "malicious": False}

    def _query_urlhaus(self, indicator: str, ind_type: str, domain: str) -> dict[str, Any] | None:
        key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
        if not key or ind_type not in {"url", "domain"} or not self._limiters["urlhaus"].allow():
            return None
        try:
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/" if ind_type == "url" else "https://urlhaus-api.abuse.ch/v1/host/"
            payload = {"url": indicator} if ind_type == "url" else {"host": domain or indicator}
            with httpx.Client(timeout=3.5) as client:
                resp = client.post(endpoint, data=payload, headers={"Auth-Key": key})
            if resp.status_code != 200:
                return {"provider": "urlhaus", "status": f"http_{resp.status_code}", "malicious": False}
            data = resp.json()
            is_hit = data.get("query_status") == "ok"
            return {"provider": "urlhaus", "status": data.get("query_status", "unknown"), "malicious": is_hit}
        except Exception:
            return {"provider": "urlhaus", "status": "unavailable", "malicious": False}

    def _query_google_safe_browsing(self, indicator: str, ind_type: str, _domain: str) -> dict[str, Any] | None:
        key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
        if not key or ind_type != "url" or not self._limiters["google_safe_browsing"].allow():
            return None
        try:
            body = {
                "client": {"clientId": "spot-the-fake", "clientVersion": "2.0.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": indicator}],
                },
            }
            with httpx.Client(timeout=3.5) as client:
                resp = client.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
                    json=body,
                )
            if resp.status_code != 200:
                return {"provider": "google_safe_browsing", "status": f"http_{resp.status_code}", "malicious": False}
            matches = resp.json().get("matches", [])
            return {"provider": "google_safe_browsing", "status": "ok", "malicious": bool(matches), "matches": len(matches)}
        except Exception:
            return {"provider": "google_safe_browsing", "status": "unavailable", "malicious": False}

    def _query_abuseipdb(self, indicator: str, ind_type: str, _domain: str) -> dict[str, Any] | None:
        key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        if not key or ind_type != "ip" or not self._limiters["abuseipdb"].allow():
            return None
        try:
            with httpx.Client(timeout=3.5) as client:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": indicator, "maxAgeInDays": 90},
                    headers={"Key": key, "Accept": "application/json"},
                )
            if resp.status_code != 200:
                return {"provider": "abuseipdb", "status": f"http_{resp.status_code}", "malicious": False}
            score = int(resp.json().get("data", {}).get("abuseConfidenceScore", 0))
            return {"provider": "abuseipdb", "status": "ok", "malicious": score >= 50, "abuse_score": score}
        except Exception:
            return {"provider": "abuseipdb", "status": "unavailable", "malicious": False}

    def _query_otx(self, indicator: str, ind_type: str, domain: str) -> dict[str, Any] | None:
        key = os.getenv("OTX_API_KEY", "").strip()
        if not key or not self._limiters["alienvault_otx"].allow():
            return None
        try:
            host = urlsplit(indicator).hostname if ind_type == "url" else (domain or indicator)
            section = "IPv4" if ind_type == "ip" else "domain"
            with httpx.Client(timeout=3.5) as client:
                resp = client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/{section}/{host}/general",
                    headers={"X-OTX-API-KEY": key},
                )
            if resp.status_code != 200:
                return {"provider": "alienvault_otx", "status": f"http_{resp.status_code}", "malicious": False}
            pulses = int(resp.json().get("pulse_info", {}).get("count", 0))
            return {"provider": "alienvault_otx", "status": "ok", "malicious": pulses >= 2, "pulse_count": pulses}
        except Exception:
            return {"provider": "alienvault_otx", "status": "unavailable", "malicious": False}


threat_intel_hub = ThreatIntelHub()
