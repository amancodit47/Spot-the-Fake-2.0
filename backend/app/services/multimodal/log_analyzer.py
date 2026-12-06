"""Security authentication log anomaly analyzer (Module 1E) and safe document inspector (Module 1F)."""

from __future__ import annotations

import base64
import re
from collections import defaultdict
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from ml.email_model.nlp_classifier import phishing_text_classifier
from ml.inference.url_model import url_phishing_model
from app.services.security_controls import MAX_DOCUMENT_BYTES, sanitize_untrusted_text
from app.services.url_privacy import sanitize_url_for_analysis


def analyze_security_logs(logs: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect brute force, impossible travel / geo diversity, and account-takeover indicators."""
    if not logs:
        return {"score": 0.0, "confidence": 0.0, "anomalies": [], "indicators": ["No logs supplied."]}

    per_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in logs:
        per_user[str(entry.get("user_id", "unknown"))].append(entry)

    anomalies: list[dict[str, Any]] = []
    indicators: list[str] = []
    max_risk = 0.0
    feature_rows = []
    user_keys = []

    for user_id, entries in per_user.items():
        failed = sum(1 for e in entries if e.get("status") == "failed")
        succeeded = sum(1 for e in entries if e.get("status") == "success")
        countries = {str(e.get("country", "UNKNOWN")).upper() for e in entries if e.get("country")}
        devices = {str(e.get("device_id", "unknown")) for e in entries if e.get("device_id")}
        ips = {str(e.get("ip_address", "")) for e in entries if e.get("ip_address")}
        feature_rows.append([len(entries), failed, len(countries), len(devices), len(ips)])
        user_keys.append(user_id)

        user_score = 0.0
        reasons = []
        if failed >= 5:
            user_score += 42.0
            reasons.append(f"High failed-login burst ({failed} failures).")
        if failed >= 3 and succeeded >= 1 and len(devices) >= 2:
            user_score += 36.0
            reasons.append("Potential account takeover: successful login on a new device following repeated failures.")
        if len(countries) >= 3:
            user_score += 28.0
            reasons.append(f"Geographically dispersed logins across {len(countries)} countries.")
        if len(ips) >= 4 and len(entries) >= 5:
            user_score += 18.0
            reasons.append(f"Access across {len(ips)} distinct IP addresses.")

        if user_score > 0:
            max_risk = max(max_risk, min(100.0, user_score))
            anomalies.append({
                "user_id": user_id,
                "event_count": len(entries),
                "failed_count": failed,
                "distinct_countries": sorted(countries),
                "distinct_devices": len(devices),
                "risk_score": round(min(100.0, user_score), 2),
                "reasons": reasons,
            })
            indicators.extend(reasons)

    if len(feature_rows) >= 5:
        matrix = np.asarray(feature_rows, dtype=np.float64)
        iso = IsolationForest(contamination=0.15, random_state=42)
        preds = iso.fit_predict(matrix)
        for idx, pred in enumerate(preds):
            if pred == -1 and user_keys[idx] not in {a["user_id"] for a in anomalies}:
                max_risk = max(max_risk, 52.0)
                anomalies.append({
                    "user_id": user_keys[idx],
                    "event_count": int(feature_rows[idx][0]),
                    "risk_score": 52.0,
                    "reasons": ["Statistical outlier across authentication session cohort (IsolationForest)."],
                })
                indicators.append(f"Statistical outlier session profile for user '{user_keys[idx]}'.")

    return {
        "score": round(min(100.0, max_risk), 2),
        "confidence": 0.82 if len(logs) >= 5 else 0.60,
        "total_events": len(logs),
        "unique_users": len(per_user),
        "anomalies": anomalies[:25],
        "indicators": list(dict.fromkeys(indicators))[:10] or ["Authentication log patterns appear within normal baseline."],
    }


_PDF_PRINTABLE_RE = re.compile(rb"[A-Za-z0-9:/._?=&@\-\s]{6,}")
_URL_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
_MACRO_HINT_RE = re.compile(r"(?i)(/JavaScript|/JS|/OpenAction|/Launch|<script|powershell|cmd\.exe|AutoOpen)")


def analyze_document(
    filename: str,
    content_base64: str | None = None,
    text_content: str | None = None,
) -> dict[str, Any]:
    """Safely inspect uploaded document text/metadata without executing active content."""
    lower_name = filename.lower().strip()
    allowed_exts = (".txt", ".csv", ".json", ".html", ".htm", ".pdf", ".eml")
    if not any(lower_name.endswith(ext) for ext in allowed_exts):
        raise ValueError(f"Unsupported document extension for '{filename}'. Allowed: {', '.join(allowed_exts)}")

    raw_bytes = b""
    extracted_text = text_content or ""
    if content_base64:
        raw_bytes = base64.b64decode(content_base64, validate=True)
        if len(raw_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(f"Document exceeds {MAX_DOCUMENT_BYTES // (1024 * 1024)} MB limit.")
        if lower_name.endswith(".pdf"):
            if not raw_bytes.startswith(b"%PDF"):
                raise ValueError("Invalid PDF header magic bytes.")
            # Safe passive extraction of printable strings without executing PDF streams
            chunks = [m.group(0).decode("latin-1", errors="ignore") for m in _PDF_PRINTABLE_RE.finditer(raw_bytes[:500_000])]
            extracted_text = f"{extracted_text}\n" + " ".join(chunks)
        else:
            extracted_text = f"{extracted_text}\n{raw_bytes.decode('utf-8', errors='ignore')}"

    clean_text = sanitize_untrusted_text(extracted_text, max_length=25000)
    score = 0.0
    indicators: list[str] = []

    if raw_bytes and _MACRO_HINT_RE.search(raw_bytes.decode("latin-1", errors="ignore")[:250_000]):
        score += 34.0
        indicators.append("Document structure contains active-content or script markers (/JavaScript, /OpenAction, or <script>).")
    elif _MACRO_HINT_RE.search(extracted_text):
        score += 24.0
        indicators.append("Document text references script or macro execution markers.")

    urls = list(dict.fromkeys(_URL_RE.findall(extracted_text)))[:5]
    suspicious_urls = []
    for u in urls:
        safe = sanitize_url_for_analysis(u)
        if safe and url_phishing_model.predict(safe)["phishing_probability"] >= 0.70:
            suspicious_urls.append(safe)
    if suspicious_urls:
        score += 28.0
        indicators.append(f"Document embeds {len(suspicious_urls)} high-risk phishing URL(s).")

    nlp = phishing_text_classifier.predict(clean_text)
    score += nlp["phishing_probability"] * 30.0
    if nlp["phishing_probability"] >= 0.60:
        indicators.append("Document text contains social-engineering or credential-lure wording.")

    return {
        "score": round(min(100.0, score), 2),
        "confidence": 0.74 if clean_text else 0.45,
        "filename": filename,
        "extracted_url_count": len(urls),
        "suspicious_urls": suspicious_urls,
        "nlp_prediction": nlp,
        "indicators": indicators or ["No malicious document metadata or phishing lures detected."],
    }
