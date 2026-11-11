import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.main import app
from app.services.risk_engine import calculate_security_risk
from ml.inference.url_features import FEATURE_COLUMNS, extract_url_features
from ml.inference.url_model import MODEL_PATH, url_phishing_model


DOMAIN_FIXTURE = {
    "domain": "fixture.example",
    "registration_available": False,
    "registration_date": None,
    "domain_age_days": None,
    "domain_age_risk": "UNKNOWN",
    "lookup_error": "RDAP omitted in deterministic integration test",
}


class PrecheckPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def post_precheck(self, url):
        # Keep these integration tests deterministic and avoid outbound RDAP.
        with patch("app.api.precheck.get_domain_intelligence", return_value=DOMAIN_FIXTURE):
            return self.client.post("/api/v1/precheck", json={"url": url})

    def test_model_artifact_is_loaded_and_matches_metadata_feature_order(self):
        self.assertTrue(MODEL_PATH.is_file())
        self.assertEqual(len(url_phishing_model.weights), len(FEATURE_COLUMNS))
        self.assertEqual(url_phishing_model.mean.shape, (len(FEATURE_COLUMNS),))
        self.assertEqual(url_phishing_model.std.shape, (len(FEATURE_COLUMNS),))
        with (BACKEND_ROOT / "ml" / "url_model" / "metadata.json").open(encoding="utf-8") as file:
            metadata = json.load(file)
        self.assertEqual(metadata["features"], FEATURE_COLUMNS)

    def test_inference_uses_training_feature_order_and_standardization(self):
        url = "https://secure-login-verify.account-check.example/verify/account/password/update"
        features = extract_url_features(url)
        vector = np.asarray([features[name] for name in FEATURE_COLUMNS], dtype=np.float64)
        scaled = (vector - url_phishing_model.mean) / np.where(url_phishing_model.std == 0, 1.0, url_phishing_model.std)
        expected_logit = float(scaled @ url_phishing_model.weights + url_phishing_model.bias)
        expected_probability = float(url_phishing_model.sigmoid(expected_logit))
        prediction = url_phishing_model.predict(url)
        self.assertAlmostEqual(prediction["phishing_probability"], round(expected_probability, 6))
        self.assertEqual(list(prediction["features"].keys()), list(features.keys()))

    def test_legitimate_example_endpoint_request_returns_valid_low_risk_schema(self):
        response = self.post_precheck("https://example.com")
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertTrue(result["allowed"])
        self.assertEqual(result["risk_level"], "LOW")
        self.assertGreaterEqual(result["phishing_probability"], 0)
        self.assertLessEqual(result["phishing_probability"], 1)
        self.assertEqual(result["risk_score"], result["phishing_probability"])
        self.assertEqual(result["domain_intelligence"]["lookup_error"], DOMAIN_FIXTURE["lookup_error"])
        self.assertEqual(result["features"]["IsHTTPS"], 1)

    def test_supported_search_queries_keep_original_model_score_but_do_not_auto_block_query_text(self):
        suspicious = "https://www.google.com/search?q=secure+login+verify+account+security+update+password"
        with patch("app.api.precheck.get_domain_intelligence", return_value=DOMAIN_FIXTURE):
            response = self.client.post("/api/v1/precheck", json={"url": suspicious})
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["phishing_probability"], 1.0)
        self.assertEqual(result["risk_score"], 1.0)
        self.assertEqual(result["features"]["SuspiciousKeywordCount"], 7)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["risk_points"], 3)
        self.assertEqual(result["risk_level"], "MEDIUM")
        self.assertEqual(result["search_context"]["engine"], "Google")
        self.assertTrue(result["search_context"]["model_probability_includes_query"])
        self.assertFalse(any("URL contains" in reason for reason in result["reasons"]))

    def test_encoded_search_query_does_not_count_query_encoding_as_destination_obfuscation(self):
        url = "https://www.google.com/search?q=secure%20login%20verify%20account%20security%20update%20password"
        with patch("app.api.precheck.get_domain_intelligence", return_value=DOMAIN_FIXTURE):
            response = self.client.post("/api/v1/precheck", json={"url": url})
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["phishing_probability"], 1.0)
        self.assertEqual(result["features"]["HasObfuscation"], 1)
        self.assertEqual(result["features"]["NoOfObfuscatedChar"], 6)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["risk_points"], 3)
        self.assertNotIn("URL contains encoded or obfuscated characters.", result["reasons"])

    def test_search_page_keeps_independent_form_security_signals(self):
        url = "https://www.google.com/search?q=secure+login+verify+account+security+update+password"
        signals = {
            "password_field_count": 1,
            "login_form_count": 1,
            "external_form_count": 1,
            "suspicious_text_count": 0,
            "brand_claims": ["google"],
        }
        with patch("app.api.page_analysis.get_domain_intelligence", return_value=DOMAIN_FIXTURE):
            response = self.client.post("/api/v1/analyze-page", json={"url": url, "signals": signals})
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["phishing_probability"], 1.0)
        self.assertEqual(result["risk_points"], 6)
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("submits to an external domain" in reason for reason in result["reasons"]))

    def test_search_recognition_requires_exact_host_path_and_query_key(self):
        from app.services.search_url_policy import identify_search_url

        self.assertEqual(identify_search_url("https://www.google.com/search?q=account")["engine"], "Google")
        self.assertIsNone(identify_search_url("https://google.com.attacker.test/search?q=account"))
        self.assertIsNone(identify_search_url("https://www.google.com/login?q=account"))
        self.assertIsNone(identify_search_url("https://www.google.com/search?redirect=account"))

    def test_synthetic_phishing_fixtures_are_scored_without_visiting_them(self):
        fixtures = (
            "https://secure-login-verify.account-check.example/verify/account/password/update",
            "http://192.0.2.44/login/verify/account/password?redirect=secure&session=0xdeadbeef",
        )
        for url in fixtures:
            with self.subTest(url=url):
                response = self.post_precheck(url)
                self.assertEqual(response.status_code, 200, response.text)
                result = response.json()
                self.assertFalse(result["allowed"])
                self.assertEqual(result["risk_level"], "HIGH")
                self.assertGreaterEqual(result["risk_points"], 6)
                self.assertGreaterEqual(result["phishing_probability"], 0.95)
                self.assertTrue(result["reasons"])
                self.assertIsNone(result.get("search_context"))

    def test_scoring_boundaries_match_extension_high_confidence_rule(self):
        def score(probability, https=1, ip=0, suspicious=0):
            prediction = {
                "phishing_probability": probability,
                "features": {"IsHTTPS": https, "IsDomainIP": ip, "SuspiciousKeywordCount": suspicious},
            }
            return calculate_security_risk(prediction, {"domain_age_risk": "UNKNOWN"})

        moderate = score(0.40)
        self.assertEqual(moderate["risk_points"], 1)
        self.assertTrue(moderate["allowed"])
        high_confidence = score(0.95, https=0, ip=1)
        self.assertEqual(high_confidence["risk_points"], 8)
        self.assertEqual(high_confidence["risk_level"], "HIGH")
        self.assertFalse(high_confidence["allowed"])

    def test_openapi_publishes_request_and_response_models(self):
        schema = self.client.get("/openapi.json").json()
        operation = schema["paths"]["/api/v1/precheck"]["post"]
        request_schema = operation["requestBody"]["content"]["application/json"]["schema"]
        response_schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertIn("PrecheckRequest", request_schema["$ref"])
        self.assertIn("PrecheckResponse", response_schema["$ref"])


if __name__ == "__main__":
    unittest.main()
