"""UPI & digital payment scam detection service (Module 4)."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit
from typing import Any

from ml.email_model.nlp_classifier import phishing_text_classifier
from app.services.security_controls import redact_financial_pii


_KNOWN_UPI_HANDLES = {
    "oksbi", "okhdfcbank", "okicici", "okaxis", "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptsbi", "pthdfc", "apl", "upi", "sbi", "hdfcbank", "icici",
}
_SCAM_UPI_TERMS = (
    "cashback", "refund", "lottery", "prize", "kyc", "reward", "verify",
    "support", "helpline", "claim", "customs", "unpaid bill", "disconnect",
    "enter pin", "upi pin", "mpin", "collect request", "scan qr to receive",
)
_UPI_ID_RE = re.compile(r"\b([a-z0-9._-]{2,64})@([a-z0-9.-]{2,32})\b", re.IGNORECASE)


def analyze_upi_scam(
    upi_id: str = "",
    upi_uri: str = "",
    message: str = "",
    amount: float | None = None,
) -> dict[str, Any]:
    indicators: list[str] = []
    score = 0.0
    parsed_params: dict[str, str] = {}
    extracted_handles: list[str] = []

    combined_text = redact_financial_pii(" ".join(part for part in (upi_id, message) if part)).strip()

    if upi_uri.strip():
        split = urlsplit(upi_uri.strip())
        if split.scheme.lower() != "upi":
            indicators.append("Payment URI does not use the standard 'upi://' scheme.")
            score += 20
        qs = parse_qs(split.query)
        for key in ("pa", "pn", "am", "tn", "cu", "mode"):
            if key in qs and qs[key]:
                parsed_params[key] = qs[key][0][:120]
        if not parsed_params.get("pa"):
            indicators.append("UPI payment URI is missing a payee VPA ('pa') parameter.")
            score += 18
        else:
            upi_id = upi_id or parsed_params["pa"]
        if amount is None and parsed_params.get("am"):
            try:
                amount = float(parsed_params["am"])
            except ValueError:
                indicators.append("UPI URI contains a malformed payment amount.")
                score += 15
        note = parsed_params.get("tn", "").lower()
        if any(term in note for term in ("refund", "cashback", "prize", "kyc", "claim")):
            indicators.append("UPI transaction note uses refund/cashback lure language (UPI PIN is never required to receive funds).")
            score += 32

    for match in _UPI_ID_RE.finditer(f"{upi_id} {combined_text}"):
        local, handle = match.group(1).lower(), match.group(2).lower()
        extracted_handles.append(f"{local}@{handle}")
        if handle not in _KNOWN_UPI_HANDLES:
            indicators.append(f"Unrecognized or non-standard UPI handle '@{handle}'.")
            score += 18
        if any(k in local for k in ("support", "helpdesk", "kyc", "refund", "care", "official", "sbi", "hdfc", "paytm")):
            indicators.append(f"UPI VPA '{local}@{handle}' embeds customer-care/brand-impersonation keywords.")
            score += 26

    lowered = combined_text.lower()
    matched_scam_terms = [t for t in _SCAM_UPI_TERMS if t in lowered]
    if matched_scam_terms:
        indicators.append(f"Payment social-engineering triggers detected: {', '.join(matched_scam_terms[:4])}.")
        score += min(35, len(matched_scam_terms) * 11)

    if any(phrase in lowered for phrase in ("enter upi pin to receive", "enter pin to claim", "approve collect request to get")):
        indicators.append("Classic reverse-collect UPI fraud lure: asks victim to authorize/enter PIN to receive money.")
        score += 35

    nlp_result = phishing_text_classifier.predict(combined_text) if combined_text else {"phishing_probability": 0.0, "top_terms": []}
    if nlp_result["phishing_probability"] >= 0.65:
        score += 20
        indicators.append("NLP scam classifier flagged high social-engineering probability.")

    if amount is not None and amount >= 25000:
        indicators.append(f"High-value payment request ({amount:.2f}) increases financial impact.")
        score += 10

    final_score = round(min(100.0, score), 2)
    return {
        "upi_scam_score": final_score,
        "is_suspicious": final_score >= 45.0,
        "extracted_vpas": sorted(set(extracted_handles))[:5],
        "parsed_upi_params": parsed_params,
        "nlp_probability": nlp_result["phishing_probability"],
        "indicators": indicators or ["No overt UPI or payment scam indicators detected."],
    }
