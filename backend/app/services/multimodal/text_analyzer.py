"""Website text and HTML/DOM multimodal analyzer reusing page_analyzer and NLP classifier."""

from __future__ import annotations

import re
from typing import Any

from ml.email_model.nlp_classifier import phishing_text_classifier
from app.services.fraud.financial_brands import financial_brand_registry
from app.services.page_analyzer import analyze_page
from app.services.security_controls import sanitize_untrusted_text


_SENSITIVE_FIELD_REQUEST = re.compile(
    r"\b(cvv|cvc|atm\s*pin|mpin|upi\s*pin|one[\s-]?time\s*password|otp|social\s*security|aadhaar|pan\s*card)\b",
    re.IGNORECASE,
)


def analyze_website_content(
    url: str | None = None,
    website_text: str | None = None,
    website_html: str | None = None,
) -> dict[str, Any]:
    page_signals: dict[str, Any] = {}
    if website_html:
        page_signals = analyze_page(website_html, url or "https://submitted.invalid/")
        extracted_text = website_text or page_signals.get("title", "")
    else:
        extracted_text = website_text or ""

    clean_text = sanitize_untrusted_text(extracted_text, max_length=25000)
    nlp = phishing_text_classifier.predict(clean_text)

    score = nlp["phishing_probability"] * 35.0
    indicators: list[str] = []
    if nlp["phishing_probability"] >= 0.60:
        indicators.append(f"Website text NLP model detected social-engineering language (p={nlp['phishing_probability']:.2f}).")

    if _SENSITIVE_FIELD_REQUEST.search(clean_text):
        score += 24.0
        indicators.append("Page requests sensitive banking credentials (OTP, PIN, CVV, or tax ID).")

    if page_signals:
        if page_signals.get("password_field_count", 0) > 0 and page_signals.get("external_form_count", 0) > 0:
            score += 32.0
            indicators.append("HTML form with password input submits to an external domain.")
        elif page_signals.get("password_field_count", 0) > 0 and page_signals.get("login_form_count", 0) > 0:
            score += 12.0
            indicators.append("HTML contains a login form with password field.")
        if page_signals.get("suspicious_text_count", 0) >= 2:
            score += 16.0
            indicators.append("HTML contains multiple suspicious security-alert phrases.")

    brand_hits = financial_brand_registry.detect_impersonation(url=url, text=clean_text)
    if brand_hits:
        score += 16.0
        indicators.append(brand_hits[0]["reason"])

    return {
        "score": round(min(100.0, score), 2),
        "confidence": 0.84 if (website_html or len(clean_text) >= 40) else 0.55,
        "nlp_prediction": nlp,
        "page_signals": page_signals,
        "brand_impersonation": brand_hits,
        "indicators": indicators or ["No strong website social-engineering signals detected."],
    }
