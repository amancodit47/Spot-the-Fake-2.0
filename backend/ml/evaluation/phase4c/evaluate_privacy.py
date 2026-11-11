"""Measure sanitization effects using synthetic secret-like URL values only."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[3]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.url_privacy import sanitize_url_for_analysis
from ml.evaluation.phase4c.evaluate_model import _vector
from ml.inference.url_features import FEATURE_COLUMNS
from ml.inference.url_model import url_phishing_model


SYNTHETIC_CASES = {
    "credentials_and_sensitive_query": "https://synthetic-user:synthetic-pass@example.com/login?session=abc123def456synthetic&campaign=synthetic#fragment-secret",
    "opaque_path_identifier": "https://example.com/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSignatureValue",
    "tracking_query": "https://example.com/search?q=synthetic+term&utm_campaign=synthetic_campaign&click_id=synthetic123",
    "sensitive_fragment": "https://example.com/docs/reference#access_token=synthetic-fragment-token",
}


def evaluate_privacy():
    output = []
    for name, raw in SYNTHETIC_CASES.items():
        safe = sanitize_url_for_analysis(raw)
        if not safe:
            output.append({"fixture": name, "error": "sanitizer rejected fixture"})
            continue
        raw_features = _vector(raw)
        safe_features = _vector(safe)
        raw_probability = url_phishing_model.predict(raw)["phishing_probability"]
        safe_probability = url_phishing_model.predict(safe)["phishing_probability"]
        changed = [
            {"feature": feature, "original": float(raw_features[i]), "sanitized": float(safe_features[i])}
            for i, feature in enumerate(FEATURE_COLUMNS) if raw_features[i] != safe_features[i]
        ]
        output.append({
            "fixture": name, "changed_features": changed,
            "original_probability": raw_probability, "sanitized_probability": safe_probability,
            "absolute_probability_delta": abs(raw_probability - safe_probability),
            "raw_url_or_secret_values_included": False,
        })
    return {"fixtures_are_synthetic": True, "production_privacy_behavior_modified": False, "results": output}


if __name__ == "__main__":
    print(json.dumps(evaluate_privacy(), indent=2, sort_keys=True))
