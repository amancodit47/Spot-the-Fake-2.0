import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from fastapi.testclient import TestClient

from app.main import app
from app.services.brand_intelligence import BRAND_DOMAINS, detect_brand_mismatches
from app.services.risk_engine import calculate_security_risk


class BrandIntelligenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_official_brand_domains_and_subdomains_are_not_mismatches(self):
        for url in ("https://paypal.com/signin", "https://secure.paypal.com/signin", "https://accounts.google.com/"):
            brand = "google" if "google" in url else "paypal"
            self.assertEqual(detect_brand_mismatches([brand], url), [])

    def test_known_brand_on_unrelated_registered_domain_returns_explainable_evidence(self):
        evidence = detect_brand_mismatches(["paypal"], "https://paypal.login-attacker.com/signin")
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["brand"], "paypal")
        self.assertEqual(evidence[0]["claimed_domain"], "login-attacker.com")
        self.assertIn("PayPal", evidence[0]["reason"])
        self.assertEqual(detect_brand_mismatches(["paypal"], "https://fixture.invalid/"), [])

    def test_brand_evidence_is_supporting_and_cannot_independently_trigger_high_risk(self):
        prediction = {
            "phishing_probability": 0.02,
            "features": {"IsHTTPS": 1, "IsDomainIP": 0, "SuspiciousKeywordCount": 0},
        }
        evidence = detect_brand_mismatches(["paypal"], "https://login-attacker.com/")
        result = calculate_security_risk(prediction, {"domain_age_risk": "UNKNOWN"}, {}, evidence)
        self.assertEqual(result["risk_points"], 1)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertTrue(result["allowed"])
        self.assertIn("supporting evidence", result["reasons"][-1])

    def test_page_analysis_accepts_allowlisted_brand_claim_and_returns_evidence(self):
        safe_domain = {
            "domain": "login-attacker.com", "registration_available": False,
            "registration_date": None, "domain_age_days": None,
            "domain_age_risk": "UNKNOWN", "lookup_error": "fixture",
        }
        with patch("app.api.page_analysis.get_domain_intelligence", return_value=safe_domain):
            response = self.client.post("/api/v1/analyze-page", json={
                "url": "https://login-attacker.com/",
                "signals": {"brand_claims": ["paypal"]},
            })
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["brand_mismatch_evidence"][0]["brand"], "paypal")
        self.assertTrue(any("PayPal" in reason for reason in result["reasons"]))

    def test_unknown_brand_claim_is_rejected_and_mapping_is_explicit(self):
        response = self.client.post("/api/v1/analyze-page", json={
            "url": "https://example.com/", "signals": {"brand_claims": ["unknown-brand"]},
        })
        self.assertEqual(response.status_code, 422)
        self.assertEqual(set(BRAND_DOMAINS), {"paypal", "amazon", "microsoft", "apple", "google", "facebook", "instagram", "linkedin", "netflix"})


if __name__ == "__main__":
    unittest.main()
