import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from fastapi.testclient import TestClient

from app.main import app


DOMAIN_FIXTURE = {
    "domain": "google.com",
    "registration_available": False,
    "registration_date": None,
    "domain_age_days": None,
    "domain_age_risk": "UNKNOWN",
    "lookup_error": "Deterministic search-page test fixture",
}


class SearchPageAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def analyze(self, url, signals):
        with patch("app.api.page_analysis.get_domain_intelligence", return_value=DOMAIN_FIXTURE):
            return self.client.post("/api/v1/analyze-page", json={"url": url, "signals": signals})

    def test_search_snippets_and_ai_overview_text_do_not_create_block_points(self):
        response = self.analyze(
            "https://www.google.com/search?q=secure+login+verify+account+security+update+password",
            {
                "suspicious_text_count": 3,
                "urgency_signal": True,
                "payment_signal": True,
                "iframe_count": 3,
                "brand_claims": ["google"],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["phishing_probability"], 1.0)
        self.assertEqual(result["risk_points"], 4)
        self.assertEqual(result["risk_level"], "MEDIUM")
        self.assertTrue(result["allowed"])
        self.assertEqual(result["page_analysis"]["suspicious_text_count"], 3)
        self.assertTrue(result["page_analysis"]["urgency_signal"])
        self.assertEqual(
            result["search_context"]["excluded_page_signals"],
            ["suspicious_text_count", "urgency_signal", "payment_signal"],
        )
        self.assertNotIn("Page contains multiple suspicious security-related phrases.", result["reasons"])
        self.assertNotIn("Page uses urgent or pressure-based language.", result["reasons"])
        self.assertNotIn("Page contains payment-related language.", result["reasons"])
        self.assertIn("Page contains multiple embedded frames.", result["reasons"])

    def test_benign_search_snippets_with_security_phrases_remain_allowed(self):
        response = self.analyze(
            "https://www.google.com/search?q=weather+in+Delhi",
            {"suspicious_text_count": 3, "urgency_signal": True, "payment_signal": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["phishing_probability"], 0.889737)
        self.assertEqual(result["risk_points"], 1)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertTrue(result["allowed"])

    def test_search_path_without_query_still_does_not_score_generic_result_text(self):
        response = self.analyze(
            "https://www.google.com/search",
            {"suspicious_text_count": 3, "urgency_signal": True, "payment_signal": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["search_context"]["engine"], "Google")
        self.assertLess(result["risk_points"], 6)
        self.assertTrue(result["allowed"])
        self.assertFalse(any(reason.startswith("Page ") for reason in result["reasons"]))

    def test_genuine_external_credential_form_remains_blocking_on_search_page(self):
        response = self.analyze(
            "https://www.google.com/search?q=secure+login+verify+account+security+update+password",
            {
                "password_field_count": 1,
                "login_form_count": 1,
                "external_form_count": 1,
                "suspicious_text_count": 0,
                "brand_claims": ["google"],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["risk_points"], 6)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("submits to an external domain" in reason for reason in result["reasons"]))

    def test_non_search_destination_keeps_text_risk_and_standard_protection(self):
        response = self.analyze(
            "https://secure-login-verify.account-check.invalid/verify/account/password/update",
            {"suspicious_text_count": 3, "urgency_signal": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertIsNone(result["search_context"])
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("multiple suspicious security-related phrases" in reason for reason in result["reasons"]))

    def test_non_search_external_credential_form_remains_blocking(self):
        response = self.analyze(
            "https://secure-login-verify.account-check.invalid/verify/account/password/update",
            {"password_field_count": 1, "login_form_count": 1, "external_form_count": 1},
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertIsNone(result["search_context"])
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("submits to an external domain" in reason for reason in result["reasons"]))

    def test_lookalike_google_hostname_does_not_get_search_page_signal_suppression(self):
        response = self.analyze(
            "https://google.com.attacker.example/search?q=weather",
            {"suspicious_text_count": 3, "urgency_signal": True},
        )
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertIsNone(result["search_context"])
        self.assertTrue(any("multiple suspicious security-related phrases" in reason for reason in result["reasons"]))


if __name__ == "__main__":
    unittest.main()
