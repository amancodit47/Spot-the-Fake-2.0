import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.services.url_privacy import sanitize_url_for_analysis
from fastapi.testclient import TestClient
from app.main import app
from ml.inference.url_features import FEATURE_COLUMNS, extract_url_features
from ml.inference.url_model import url_phishing_model


class URLPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_common_secrets_and_personal_values_are_redacted_and_idempotent(self):
        examples = [
            "https://user:password@example.com/reset?access_token=phase4a&email=person%40example.com#fragment-secret",
            "https://safe.example/login?session=0xdeadbeef&continue=verify",
            "https://safe.example/account/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
        ]
        for original in examples:
            with self.subTest(original=original):
                safe = sanitize_url_for_analysis(original)
                self.assertIsNotNone(safe)
                self.assertEqual(sanitize_url_for_analysis(safe), safe)
                for secret in ("password@example", "phase4a", "person%40example.com", "fragment-secret", "deadbeef", "eyJhbGciOiJIUzI1NiJ9"):
                    self.assertNotIn(secret, safe)

    def test_query_redaction_preserves_training_feature_vector_for_security_fixtures(self):
        fixtures = [
            "https://example.com/login?token=phase4a&continue=verify",
            "https://secure-login-verify.account-check.example/verify/account/password/update?session=0xdeadbeef&next=signin",
            "http://192.0.2.44/login/verify/account/password?redirect=secure&session=0xdeadbeef",
        ]
        for original in fixtures:
            with self.subTest(original=original):
                safe = sanitize_url_for_analysis(original)
                before = extract_url_features(original)
                after = extract_url_features(safe)
                self.assertEqual(list(after), FEATURE_COLUMNS)
                self.assertEqual(before, after)
                before_probability = url_phishing_model.predict(original)["phishing_probability"]
                after_probability = url_phishing_model.predict(safe)["phishing_probability"]
                self.assertEqual(before_probability, after_probability)

    def test_opaque_path_token_only_changes_path_entropy_on_synthetic_fixture(self):
        original = "https://secure.example/account/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig?email=person%40example.com"
        safe = sanitize_url_for_analysis(original)
        before = extract_url_features(original)
        after = extract_url_features(safe)
        changed = {key for key in before if before[key] != after[key]}
        self.assertEqual(changed, {"PathEntropy"})
        probability_delta = abs(url_phishing_model.predict(original)["phishing_probability"] - url_phishing_model.predict(safe)["phishing_probability"])
        self.assertLessEqual(probability_delta, 0.01)

    def test_api_inference_uses_sanitized_url_and_page_response_does_not_echo_secrets(self):
        original = "https://example.com/login?token=private-token-123&continue=verify#private-fragment"
        safe = sanitize_url_for_analysis(original)
        domain = {
            "domain": "example.com", "registration_available": False,
            "registration_date": None, "domain_age_days": None,
            "domain_age_risk": "UNKNOWN", "lookup_error": "fixture",
        }
        with patch("app.api.precheck.get_domain_intelligence", return_value=domain):
            precheck = self.client.post("/api/v1/precheck", json={"url": original})
        self.assertEqual(precheck.status_code, 200, precheck.text)
        expected_features = extract_url_features(safe)
        self.assertEqual(precheck.json()["features"], expected_features)

        with patch("app.api.page_analysis.get_domain_intelligence", return_value=domain):
            page = self.client.post("/api/v1/analyze-page", json={"url": original, "signals": {}})
        self.assertEqual(page.status_code, 200, page.text)
        body = page.text
        self.assertNotIn("private-token-123", body)
        self.assertNotIn("private-fragment", body)
        self.assertEqual(page.json()["url"], safe)


if __name__ == "__main__":
    unittest.main()
