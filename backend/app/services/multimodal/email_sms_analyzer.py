"""Email and SMS phishing & social-engineering analysis services (Module 1D)."""

from __future__ import annotations

import re
from typing import Any

from ml.email_model.nlp_classifier import phishing_text_classifier
from ml.inference.url_model import url_phishing_model
from app.services.fraud.financial_brands import financial_brand_registry
from app.services.fraud.upi_scam_analyzer import analyze_upi_scam
from app.services.security_controls import redact_financial_pii, sanitize_untrusted_text
from app.services.url_privacy import sanitize_url_for_analysis


_URL_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
_EMAIL_DOMAIN_RE = re.compile(r"@([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)
_RISKY_ATTACHMENT_EXT = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".iso", ".xlsm", ".docm", ".zip", ".html")
_OTP_LURE_RE = re.compile(r"\b(share\s+(?:your\s+)?otp|provide\s+otp|verification\s+code|cvv|mpin|atm\s+pin)\b", re.IGNORECASE)
_URGENCY_RE = re.compile(r"\b(urgent|immediately|suspended|blocked|within\s+\d+\s+hours|legal\s+action|unauthorized|locked)\b", re.IGNORECASE)


def _extract_domain(address: str) -> str:
    match = _EMAIL_DOMAIN_RE.search(address or "")
    return match.group(1).lower() if match else ""


def _inspect_embedded_urls(text: str) -> list[dict[str, Any]]:
    urls = list(dict.fromkeys(_URL_RE.findall(text or "")))[:5]
    results = []
    for raw in urls:
        safe = sanitize_url_for_analysis(raw)
        if not safe:
            continue
        pred = url_phishing_model.predict(safe)
        results.append({
            "url": safe,
            "phishing_probability": pred["phishing_probability"],
            "is_suspicious": pred["phishing_probability"] >= 0.70,
        })
    return results


def analyze_email(
    sender: str = "",
    reply_to: str = "",
    subject: str = "",
    body: str = "",
    authentication_results: str = "",
    attachment_names: list[str] | None = None,
) -> dict[str, Any]:
    clean_subject = sanitize_untrusted_text(subject, max_length=500)
    clean_body = sanitize_untrusted_text(body, max_length=20000)
    combined = f"{clean_subject}\n{clean_body}".strip()

    score = 0.0
    indicators: list[str] = []

    sender_domain = _extract_domain(sender)
    reply_domain = _extract_domain(reply_to)
    if sender_domain and reply_domain and sender_domain != reply_domain:
        score += 24.0
        indicators.append(f"Sender domain '{sender_domain}' differs from Reply-To domain '{reply_domain}'.")

    auth_lower = (authentication_results or "").lower()
    if auth_lower:
        for proto in ("spf", "dkim", "dmarc"):
            if f"{proto}=fail" in auth_lower or f"{proto}=softfail" in auth_lower:
                score += 18.0
                indicators.append(f"Email authentication header indicates {proto.upper()} failure.")

    risky_attachments = [
        name for name in (attachment_names or [])
        if any(name.lower().strip().endswith(ext) for ext in _RISKY_ATTACHMENT_EXT)
    ]
    if risky_attachments:
        score += 22.0
        indicators.append(f"Suspicious attachment extension detected (metadata-only check): {', '.join(risky_attachments[:3])}.")

    embedded_urls = _inspect_embedded_urls(body)
    high_risk_urls = [u for u in embedded_urls if u["phishing_probability"] >= 0.70]
    if high_risk_urls:
        score += 28.0
        indicators.append(f"{len(high_risk_urls)} embedded URL(s) scored high phishing probability by ML model.")

    nlp = phishing_text_classifier.predict(combined)
    score += nlp["phishing_probability"] * 32.0
    if nlp["phishing_probability"] >= 0.60:
        indicators.append(
            f"NLP classifier detected social-engineering patterns (p={nlp['phishing_probability']:.2f}; terms: {', '.join(nlp['top_terms'][:4])})."
        )

    if _OTP_LURE_RE.search(combined):
        score += 20.0
        indicators.append("Message requests sensitive authentication/payment secrets (OTP, PIN, or CVV).")

    if _URGENCY_RE.search(combined):
        score += 10.0
        indicators.append("Urgency or account-suspension coercion language detected.")

    brand_hits = financial_brand_registry.detect_impersonation(
        url=embedded_urls[0]["url"] if embedded_urls else None,
        text=f"{sender} {combined}",
    )
    if brand_hits and (sender_domain and not any(sender_domain.endswith(d) for hit in brand_hits for d in hit["official_domains"])):
        score += 18.0
        indicators.append(f"Claims financial/enterprise brand '{brand_hits[0]['display_name']}' from unverified sender domain '{sender_domain}'.")

    final_score = round(min(100.0, score), 2)
    confidence = 0.85 if (embedded_urls or auth_lower or sender_domain) else 0.68
    return {
        "score": final_score,
        "confidence": confidence,
        "nlp_prediction": nlp,
        "sender_domain": sender_domain or None,
        "reply_to_domain": reply_domain or None,
        "embedded_urls": embedded_urls,
        "risky_attachments": risky_attachments,
        "brand_impersonation": brand_hits,
        "indicators": indicators or ["No strong email phishing or spoofing indicators detected."],
        "sanitized_excerpt": redact_financial_pii(clean_body[:280]),
    }


def analyze_sms(sender: str = "", message: str = "") -> dict[str, Any]:
    clean_msg = sanitize_untrusted_text(message, max_length=5000)
    score = 0.0
    indicators: list[str] = []

    nlp = phishing_text_classifier.predict(clean_msg)
    score += nlp["phishing_probability"] * 38.0
    if nlp["phishing_probability"] >= 0.60:
        indicators.append(f"SMS NLP classifier flagged scam probability (p={nlp['phishing_probability']:.2f}).")

    embedded_urls = _inspect_embedded_urls(message)
    if any(u["is_suspicious"] for u in embedded_urls):
        score += 28.0
        indicators.append("SMS contains suspicious or obfuscated link(s).")

    if any(shortener in clean_msg.lower() for shortener in ("bit.ly/", "tinyurl.com/", "t.co/", "rb.gy/", "is.gd/")):
        score += 14.0
        indicators.append("SMS uses URL shortener often abused in smishing campaigns.")

    if _OTP_LURE_RE.search(clean_msg):
        score += 24.0
        indicators.append("SMS attempts OTP/PIN/CVV social engineering.")

    upi_check = analyze_upi_scam(message=clean_msg)
    if upi_check["is_suspicious"]:
        score = max(score, upi_check["upi_scam_score"])
        indicators.extend(upi_check["indicators"][:2])

    brand_hits = financial_brand_registry.detect_impersonation(
        url=embedded_urls[0]["url"] if embedded_urls else None,
        text=f"{sender} {clean_msg}",
    )
    if brand_hits:
        score += 12.0
        indicators.append(f"References protected brand '{brand_hits[0]['display_name']}'.")

    final_score = round(min(100.0, score), 2)
    return {
        "score": final_score,
        "confidence": 0.78 if embedded_urls else 0.70,
        "nlp_prediction": nlp,
        "embedded_urls": embedded_urls,
        "upi_analysis": upi_check,
        "brand_impersonation": brand_hits,
        "indicators": list(dict.fromkeys(indicators)) or ["No strong SMS fraud indicators detected."],
    }
