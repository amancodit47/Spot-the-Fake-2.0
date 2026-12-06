"""Configurable banking, payment, and enterprise brand intelligence registry with typosquatting checks."""

from __future__ import annotations

import threading
from typing import Any

from app.services.domain_intelligence import get_registered_domain
from app.services.v2_store import gaai_repository


DEFAULT_BRAND_PROFILES: list[dict[str, Any]] = [
    {"brand_id": "paypal", "display_name": "PayPal", "official_domains": ["paypal.com", "paypalobjects.com"], "sector": "payments", "keywords": ["paypal", "pypal"], "primary_colors": ["blue", "navy"]},
    {"brand_id": "chase", "display_name": "Chase Bank", "official_domains": ["chase.com", "jpmorganchase.com"], "sector": "banking", "keywords": ["chase", "jpmorgan"], "primary_colors": ["blue"]},
    {"brand_id": "bankofamerica", "display_name": "Bank of America", "official_domains": ["bankofamerica.com", "bofa.com"], "sector": "banking", "keywords": ["bank of america", "bofa"], "primary_colors": ["red", "blue"]},
    {"brand_id": "wellsfargo", "display_name": "Wells Fargo", "official_domains": ["wellsfargo.com"], "sector": "banking", "keywords": ["wells fargo", "wellsfargo"], "primary_colors": ["red", "yellow"]},
    {"brand_id": "citibank", "display_name": "Citibank", "official_domains": ["citi.com", "citibank.com"], "sector": "banking", "keywords": ["citibank", "citi online"], "primary_colors": ["blue", "red"]},
    {"brand_id": "sbi", "display_name": "State Bank of India", "official_domains": ["onlinesbi.sbi", "sbi.co.in", "bank.sbi"], "sector": "banking", "keywords": ["onlinesbi", "state bank of india", "yono sbi"], "primary_colors": ["blue"]},
    {"brand_id": "hdfc", "display_name": "HDFC Bank", "official_domains": ["hdfcbank.com", "hdfcbank.net.in"], "sector": "banking", "keywords": ["hdfc bank", "hdfcbank", "netbanking hdfc"], "primary_colors": ["navy", "red"]},
    {"brand_id": "icici", "display_name": "ICICI Bank", "official_domains": ["icicibank.com"], "sector": "banking", "keywords": ["icici bank", "icicibank", "imobile"], "primary_colors": ["orange", "navy"]},
    {"brand_id": "paytm", "display_name": "Paytm", "official_domains": ["paytm.com", "paytmbank.com"], "sector": "upi", "keywords": ["paytm", "paytm wallet", "paytm kyc"], "primary_colors": ["blue", "cyan"]},
    {"brand_id": "phonepe", "display_name": "PhonePe", "official_domains": ["phonepe.com"], "sector": "upi", "keywords": ["phonepe", "phone pe"], "primary_colors": ["purple"]},
    {"brand_id": "gpay", "display_name": "Google Pay", "official_domains": ["pay.google.com", "google.com"], "sector": "upi", "keywords": ["google pay", "gpay", "tez"], "primary_colors": ["blue", "green"]},
    {"brand_id": "stripe", "display_name": "Stripe", "official_domains": ["stripe.com"], "sector": "fintech", "keywords": ["stripe", "stripe dashboard"], "primary_colors": ["purple", "blue"]},
    {"brand_id": "microsoft", "display_name": "Microsoft", "official_domains": ["microsoft.com", "live.com", "microsoftonline.com"], "sector": "enterprise", "keywords": ["microsoft", "office 365", "microsoft 365", "outlook"], "primary_colors": ["blue", "grey"]},
    {"brand_id": "apple", "display_name": "Apple", "official_domains": ["apple.com", "icloud.com"], "sector": "enterprise", "keywords": ["apple id", "icloud"], "primary_colors": ["grey", "black"]},
    {"brand_id": "google", "display_name": "Google", "official_domains": ["google.com", "accounts.google.com"], "sector": "enterprise", "keywords": ["google account", "gmail"], "primary_colors": ["blue", "red"]},
    {"brand_id": "amazon", "display_name": "Amazon", "official_domains": ["amazon.com", "amazon.in", "amazon.co.uk"], "sector": "enterprise", "keywords": ["amazon", "aws console"], "primary_colors": ["orange", "navy"]},
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


class FinancialBrandRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._seeded = False

    def _ensure_seeded(self) -> None:
        if self._seeded:
            return
        with self._lock:
            if self._seeded:
                return
            existing = {b["brand_id"] for b in gaai_repository.list_items("financial_brands", limit=100)}
            for profile in DEFAULT_BRAND_PROFILES:
                if profile["brand_id"] not in existing:
                    gaai_repository.upsert("financial_brands", "brand_id", profile["brand_id"], profile)
            self._seeded = True

    def list_brands(self) -> list[dict[str, Any]]:
        self._ensure_seeded()
        return gaai_repository.list_items("financial_brands", limit=100)

    def register_brand(self, profile: dict[str, Any]) -> dict[str, Any]:
        self._ensure_seeded()
        normalized = {
            "brand_id": profile["brand_id"].lower().strip(),
            "display_name": profile["display_name"].strip(),
            "official_domains": [d.lower().strip() for d in profile["official_domains"]],
            "sector": profile.get("sector", "banking"),
            "keywords": [k.lower().strip() for k in profile.get("keywords", [])] or [profile["display_name"].lower().strip()],
            "primary_colors": profile.get("primary_colors", []),
        }
        return gaai_repository.upsert("financial_brands", "brand_id", normalized["brand_id"], normalized)

    def detect_impersonation(
        self,
        url: str | None = None,
        text: str = "",
        explicit_claims: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Detect financial/enterprise brand claims on non-official domains or lookalike typosquatting."""
        self._ensure_seeded()
        brands = self.list_brands()
        actual_domain = get_registered_domain(url) if url else ""
        lowered_text = (text or "").lower()
        claims_set = {c.lower().strip() for c in (explicit_claims or [])}
        findings: list[dict[str, Any]] = []

        for brand in brands:
            official = [d.lower() for d in brand.get("official_domains", [])]
            if actual_domain and any(actual_domain == dom or actual_domain.endswith(f".{dom}") for dom in official):
                continue

            matched_keywords = [kw for kw in brand.get("keywords", []) if kw and kw in lowered_text]
            claimed = brand["brand_id"] in claims_set or bool(matched_keywords)

            lookalike_match = None
            if actual_domain:
                actual_label = actual_domain.split(".")[0]
                for dom in official:
                    ref_label = dom.split(".")[0]
                    dist = _levenshtein(actual_label, ref_label)
                    if 0 < dist <= 2 and len(ref_label) >= 4:
                        lookalike_match = {"reference_domain": dom, "edit_distance": dist}
                        break
                    if ref_label in actual_domain and actual_domain not in official:
                        lookalike_match = {"reference_domain": dom, "substring_abuse": True}
                        break

            if claimed or lookalike_match:
                if actual_domain:
                    reason = (
                        f"Content/domain signals reference {brand['display_name']} ({brand['sector']}) "
                        f"while hosted on non-official domain '{actual_domain}'."
                    )
                else:
                    reason = f"Submitted content references {brand['display_name']} ({brand['sector']}) without verified official origin."
                findings.append({
                    "brand_id": brand["brand_id"],
                    "display_name": brand["display_name"],
                    "sector": brand["sector"],
                    "actual_domain": actual_domain or None,
                    "official_domains": official,
                    "matched_keywords": matched_keywords[:5],
                    "lookalike": lookalike_match,
                    "reason": reason,
                })
                if len(findings) >= 5:
                    break
        return findings


financial_brand_registry = FinancialBrandRegistry()
