import sys
import unittest
from pathlib import Path

import numpy as np

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.services.url_privacy import sanitize_url_for_analysis
from ml.evaluation.phase4c.phase4d import _transformations, analyze_privacy_rows, sanitized_error_examples, threshold_sweep


class Phase4DThresholdTests(unittest.TestCase):
    def test_threshold_sweep_reports_expected_confusions_and_metrics(self):
        output = threshold_sweep([0, 0, 1, 1], [0.1, 0.4, 0.6, 0.9], (0.3, 0.5, 0.8))
        self.assertEqual([row["threshold"] for row in output], [0.3, 0.5, 0.8])
        self.assertEqual((output[0]["tp"], output[0]["tn"], output[0]["fp"], output[0]["fn"]), (2, 1, 1, 0))
        self.assertEqual((output[1]["tp"], output[1]["tn"], output[1]["fp"], output[1]["fn"]), (2, 2, 0, 0))
        self.assertEqual((output[2]["tp"], output[2]["tn"], output[2]["fp"], output[2]["fn"]), (1, 2, 0, 1))
        self.assertEqual(output[0]["false_positive_rate"], 0.5)
        self.assertEqual(output[2]["false_negative_rate"], 0.5)

    def test_default_thresholds_cover_requested_range(self):
        output = threshold_sweep([0, 1], [0.2, 0.8])
        self.assertEqual([row["threshold"] for row in output], [0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99])


class Phase4DPrivacyTests(unittest.TestCase):
    def test_transform_types_do_not_return_url_values(self):
        raw = "https://synthetic-user:synthetic-password@example.com/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSignatureValue?session=private-session-value#private-fragment"
        safe = sanitize_url_for_analysis(raw)
        categories = _transformations(raw, safe)
        self.assertIn("userinfo_removed", categories)
        self.assertIn("fragment_removed", categories)
        self.assertIn("opaque_path_segment_masked", categories)
        self.assertIn("sensitive_query_value_masked", categories)
        self.assertNotIn("synthetic-password", str(categories))
        self.assertNotIn("private-session-value", str(categories))

    def test_privacy_analysis_omits_raw_and_sanitized_url_content(self):
        urls = [
            "https://example.com/login?session=private-session-value#private-fragment",
            "https://example.org/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSignatureValue",
        ]
        result = analyze_privacy_rows(urls, [1, 0])
        rendered = str(result)
        self.assertTrue(result["privacy_sensitive_source_values_written"] is False)
        self.assertNotIn("private-session-value", rendered)
        self.assertNotIn("private-fragment", rendered)
        self.assertNotIn("syntheticSignatureValue", rendered)
        self.assertTrue(all("raw_url" not in row and "url" not in row for row in result["sanitized_examples"]))

    def test_sanitized_error_report_contains_only_aggregate_metrics(self):
        threshold_report = {
            "probability_thresholds": [{"threshold": 0.5, "fp": 2, "fn": 3, "false_positive_rate": 0.1, "false_negative_rate": 0.2}],
            "backend_risk_policy": {"metrics": {"tp": 1, "tn": 2, "fp": 3, "fn": 4}},
            "extension_confirmed_block_policy": {"metrics": {"tp": 5, "tn": 6, "fp": 7, "fn": 8}},
        }
        output = sanitized_error_examples(threshold_report)
        self.assertFalse(output["dataset_url_content_included"])
        self.assertEqual(output["examples"][0]["false_positive_count"], 2)
        self.assertIn("omitted", output["examples"][0]["url_examples"])


if __name__ == "__main__":
    unittest.main()
