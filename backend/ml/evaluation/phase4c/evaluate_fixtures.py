"""Run synthetic reserved-host fixtures through the frozen model; no URL is visited."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

BACKEND_ROOT = Path(__file__).resolve().parents[3]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.risk_engine import calculate_security_risk
from app.services.url_privacy import sanitize_url_for_analysis
from ml.evaluation.phase4c.evaluate_model import _vector
from ml.inference.url_features import FEATURE_COLUMNS
from ml.inference.url_model import url_phishing_model


def run_fixtures():
    data = json.loads((Path(__file__).parent / "fixtures" / "synthetic_urls.json").read_text(encoding="utf-8"))
    result = []
    for fixture in data["cases"]:
        original = fixture["url"]
        sanitized = sanitize_url_for_analysis(original)
        if not sanitized:
            result.append({"id": fixture["id"], "expected": fixture["expected"], "error": "sanitizer rejected URL"})
            continue
        features = _vector(sanitized)
        prediction = url_phishing_model.predict(sanitized)
        risk = calculate_security_risk(
            {"phishing_probability": prediction["phishing_probability"], "features": dict(zip(FEATURE_COLUMNS, features.tolist()))},
            {"domain_age_risk": "UNKNOWN", "domain_age_days": None},
        )
        result.append({
            "id": fixture["id"], "expected_class": fixture["expected"],
            "phishing_probability": prediction["phishing_probability"],
            "legitimate_probability": prediction["legitimate_probability"],
            "predicted_class_at_0_5": "phishing" if prediction["phishing_probability"] >= 0.5 else "legitimate",
            "risk_points": risk["risk_points"], "risk_level": risk["risk_level"], "allowed": risk["allowed"],
            "important_features": {name: prediction["features"][name] for name in (
                "URLLength", "DomainLength", "IsDomainIP", "NoOfSubDomain", "HasObfuscation", "IsHTTPS",
                "PathLength", "QueryLength", "SuspiciousKeywordCount", "HostnameEntropy", "PathEntropy",
            )},
            "reasons": risk["reasons"],
            "note": "Synthetic fixture only; not a real-world accuracy measurement.",
        })
    return {"notice": data["notice"], "production_artifact_modified": False, "website_navigation_performed": False, "results": result}


if __name__ == "__main__":
    print(json.dumps(run_fixtures(), indent=2, sort_keys=True))
