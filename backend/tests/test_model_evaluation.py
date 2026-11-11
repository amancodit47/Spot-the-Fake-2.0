import sys
import unittest
from pathlib import Path

import numpy as np

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from ml.evaluation.phase4c.data import inspect_rows, map_source_labels
from ml.evaluation.phase4c.evaluate_fixtures import run_fixtures
from ml.evaluation.phase4c.evaluate_privacy import evaluate_privacy
from ml.evaluation.phase4c.evaluate_model import evaluate
from ml.evaluation.phase4c.features import per_example_contributions
from ml.evaluation.phase4c.metrics import calibration_bins, calibration_metrics, classification_metrics, legacy_roc_auc_without_tie_averaging, pr_auc, roc_auc
from ml.evaluation.phase4c.splits import grouped_three_way_split, grouped_two_way_split, reproduce_legacy_random_split, split_summary
from ml.inference.url_features import FEATURE_COLUMNS, extract_url_features
from ml.inference.url_model import url_phishing_model


class EvaluationMetricTests(unittest.TestCase):
    def test_classification_metrics_and_threshold(self):
        result = classification_metrics([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8], 0.5)
        self.assertEqual((result["tn"], result["fp"], result["fn"], result["tp"]), (2, 0, 1, 1))
        self.assertEqual(result["specificity"], 1.0)
        self.assertEqual(result["false_negative_rate"], 0.5)
        self.assertAlmostEqual(result["roc_auc"], 0.75)
        self.assertEqual(classification_metrics([0, 1], [0.6, 0.6], 0.7)["tp"], 0)

    def test_tied_scores_and_single_class_auc_are_handled(self):
        self.assertAlmostEqual(roc_auc([0, 1], [0.5, 0.5]), 0.5)
        self.assertEqual(legacy_roc_auc_without_tie_averaging([0, 1], [0.5, 0.5]), 1.0)
        self.assertIsNone(roc_auc([1, 1], [0.2, 0.8]))
        self.assertIsNone(pr_auc([0, 0], [0.2, 0.8]))

    def test_calibration_metrics_handle_empty_bins_and_extreme_scores(self):
        rows = calibration_bins([0, 1], [0.0, 1.0], bins=5)
        self.assertEqual(rows[0]["count"], 1)
        self.assertEqual(rows[-1]["count"], 1)
        self.assertIsNone(rows[1]["mean_predicted"])
        output = calibration_metrics([0, 1], [0.0, 1.0], bins=5)
        self.assertEqual(output["brier_score"], 0.0)
        self.assertTrue(np.isfinite(output["log_loss"]))


class EvaluationSplitTests(unittest.TestCase):
    def setUp(self):
        self.urls = [
            "https://a.example.com/1", "https://b.example.com/2", "https://shop.alpha.co.uk/1",
            "https://login.beta.co.uk/2", "https://x.gamma.net/1", "https://y.delta.org/2",
            "https://secure.epsilon.io/3", "https://docs.zeta.dev/4", "https://one.eta.app/5", "https://two.theta.info/6",
        ]
        self.labels = np.asarray([0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8)

    def test_three_way_group_split_is_deterministic_and_disjoint(self):
        first = grouped_three_way_split(self.urls, self.labels, seed=17)
        second = grouped_three_way_split(self.urls, self.labels, seed=17)
        for part in first:
            np.testing.assert_array_equal(first[part], second[part])
        summary = split_summary(self.urls, self.labels, first)
        self.assertTrue(all(value == 0 for value in summary["domain_overlap"].values()))
        self.assertEqual(sum(summary[name]["rows"] for name in ("train", "calibration", "final")), len(self.urls))
        self.assertEqual(summary["train"]["rows"] + summary["calibration"]["rows"] + summary["final"]["rows"], len(self.urls))

    def test_domain_group_keeps_sibling_subdomains_together(self):
        partitions = grouped_two_way_split(self.urls, self.labels, seed=42)
        where = {}
        for name, indices in partitions.items():
            for i in indices:
                where.setdefault("example.com" if "example.com" in self.urls[i] else self.urls[i], name)
                if "example.com" in self.urls[i]:
                    self.assertEqual(where["example.com"], name)

    def test_legacy_random_split_is_deterministic_and_complete(self):
        train, test = reproduce_legacy_random_split(self.labels, seed=42)
        train_again, test_again = reproduce_legacy_random_split(self.labels, seed=42)
        np.testing.assert_array_equal(train, train_again)
        np.testing.assert_array_equal(test, test_again)
        self.assertFalse(set(train) & set(test))
        self.assertEqual(len(train) + len(test), len(self.labels))

    def test_dataset_audit_reports_conflicting_exact_url_rows(self):
        output = inspect_rows(["https://a.example/", "https://a.example/", "bad://"], [0, 1, 0])
        self.assertEqual(output["duplicate_rows"], 1)
        self.assertEqual(output["conflicting_duplicate_rows"], 1)
        self.assertEqual(output["malformed_rows"], 1)
        np.testing.assert_array_equal(map_source_labels([0, 1]), [1, 0])


class FrozenModelAnalysisTests(unittest.TestCase):
    def test_contributions_reproduce_frozen_model_logit(self):
        url = "https://en.wikipedia.org/wiki/G"
        features = extract_url_features(url)
        contributions = per_example_contributions(features, url_phishing_model.mean, url_phishing_model.std, url_phishing_model.weights, url_phishing_model.bias, limit=31)
        prediction = url_phishing_model.predict(url)
        self.assertAlmostEqual(1 / (1 + np.exp(-contributions["logit"])), prediction["phishing_probability"], places=6)
        self.assertEqual(contributions["top_contributions"][0]["feature"], "PathEntropy")

    def test_synthetic_and_privacy_evaluations_do_not_expose_url_strings(self):
        fixtures = run_fixtures()
        self.assertFalse(fixtures["website_navigation_performed"])
        self.assertEqual(len(fixtures["results"]), 12)
        privacy = evaluate_privacy()
        self.assertTrue(privacy["fixtures_are_synthetic"])
        self.assertTrue(all(row.get("raw_url_or_secret_values_included") is False for row in privacy["results"]))
        self.assertNotIn("synthetic-pass", str(privacy))

    def test_evaluation_pipeline_smoke_run_does_not_mislabel_fixture_data(self):
        import json
        fixture_file = BACKEND_ROOT / "ml" / "evaluation" / "phase4c" / "fixtures" / "synthetic_urls.json"
        cases = json.loads(fixture_file.read_text(encoding="utf-8"))["cases"]
        urls = [item["url"] for item in cases]
        labels = [int(item["expected"] == "phishing") for item in cases]
        report = evaluate(urls, labels, {"source": "synthetic smoke test", "source_version": "not production data"})
        self.assertEqual(report["dataset"]["source"], "synthetic smoke test")
        self.assertEqual(report["historical_metric_reproduction"]["status"], "mismatch_or_unverified")
        self.assertFalse(report["probability_calibration"]["calibration_was_applied"])
        self.assertEqual(report["domain_separated_partitions"]["calibration_final_domain_overlap"], 0)
        self.assertEqual(report["domain_separated_partitions"]["final_train_domain_overlap"], 0)


if __name__ == "__main__":
    unittest.main()
