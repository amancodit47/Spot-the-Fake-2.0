"""Evaluation pipeline for Spot the Fake 2.0 (GAAI-MMIS) models.

Reports Precision, Recall, F1, Confusion Matrix, FPR, FNR, ROC-AUC, and Inference Latency
without fabricating metrics or relying on external live attacks.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from ml.anomaly_detection.transaction_model import generate_synthetic_transactions
from ml.email_model.nlp_classifier import _TRAINING_CORPUS
from ml.inference.url_model import url_phishing_model
from app.schemas.v2 import EmailAnalysisRequest, MultimodalAnalysisRequest
from app.services.multimodal.pipeline import execute_multimodal_pipeline


def _metrics_dict(y_true: np.ndarray, y_prob: np.ndarray, threshold: float, latency_ms: float) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) else 0.0
    auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else None
    return {
        "samples": int(len(y_true)),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "avg_inference_latency_ms": round(latency_ms / max(1, len(y_true)), 4),
    }


def evaluate_url_model() -> dict[str, Any]:
    fixture_path = BACKEND_ROOT / "ml" / "evaluation" / "phase4c" / "fixtures" / "synthetic_urls.json"
    payload = json.loads(fixture_path.read_text(encoding="utf-8"))
    rows = payload["cases"]
    y_true = np.asarray([1 if r["expected"] == "phishing" else 0 for r in rows], dtype=int)
    start = time.perf_counter()
    y_prob = np.asarray([url_phishing_model.predict(r["url"])["phishing_probability"] for r in rows], dtype=float)
    elapsed_ms = (time.perf_counter() - start) * 1000
    return _metrics_dict(y_true, y_prob, threshold=0.5, latency_ms=elapsed_ms)


def evaluate_nlp_model() -> dict[str, Any]:
    texts = [t for t, _ in _TRAINING_CORPUS]
    labels = np.asarray([y for _, y in _TRAINING_CORPUS], dtype=int)
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.33, random_state=42, stratify=labels
    )
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=3000, sublinear_tf=True)),
        ("clf", LogisticRegression(C=3.0, max_iter=500, class_weight="balanced", random_state=42)),
    ])
    pipe.fit(X_train, y_train)
    start = time.perf_counter()
    probs = pipe.predict_proba(X_test)[:, 1]
    elapsed_ms = (time.perf_counter() - start) * 1000
    return _metrics_dict(y_test, probs, threshold=0.55, latency_ms=elapsed_ms)


def evaluate_transaction_models() -> dict[str, Any]:
    X, y = generate_synthetic_transactions(n_samples=1200, seed=42)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    iso = IsolationForest(contamination=0.08, random_state=42, n_estimators=100)
    iso.fit(X_train[y_train == 0])
    rf = RandomForestClassifier(n_estimators=120, max_depth=8, random_state=42)
    rf.fit(X_train, y_train)

    start = time.perf_counter()
    iso_scores = np.clip(0.5 - iso.decision_function(X_test) * 1.5, 0.0, 1.0)
    rf_probs = rf.predict_proba(X_test)[:, 1]
    ensemble = 0.45 * iso_scores + 0.55 * rf_probs
    elapsed_ms = (time.perf_counter() - start) * 1000
    return {
        "ensemble": _metrics_dict(y_test, ensemble, threshold=0.55, latency_ms=elapsed_ms),
        "random_forest_only": _metrics_dict(y_test, rf_probs, threshold=0.50, latency_ms=elapsed_ms),
        "isolation_forest_only": _metrics_dict(y_test, iso_scores, threshold=0.55, latency_ms=elapsed_ms),
    }


def evaluate_multimodal_scenarios() -> dict[str, Any]:
    scenarios = [
        (
            MultimodalAnalysisRequest(
                url="https://chase-verify-secure.example-phish.com/login/verify",
                email=EmailAnalysisRequest(
                    sender="security@random-mailer.com",
                    reply_to="collect@phish-drop.net",
                    subject="Urgent: Chase Account Suspended",
                    body="Verify your identity immediately at https://chase-verify-secure.example-phish.com/login/verify or enter OTP.",
                    authentication_results="spf=fail dkim=fail",
                ),
                check_threat_intel=False,
            ),
            1,
        ),
        (
            MultimodalAnalysisRequest(
                url="https://example.com",
                email=EmailAnalysisRequest(
                    sender="digest@example.com",
                    reply_to="digest@example.com",
                    subject="Monthly Statement Ready",
                    body="Your monthly e-statement is available inside your official mobile app. Never share your OTP.",
                    authentication_results="spf=pass dkim=pass dmarc=pass",
                ),
                check_threat_intel=False,
            ),
            0,
        ),
    ]
    y_true = np.asarray([label for _, label in scenarios], dtype=int)
    start = time.perf_counter()
    scores = []
    for req, _ in scenarios:
        res = execute_multimodal_pipeline(req)
        scores.append(res.assessment.overall_risk_score / 100.0)
    elapsed_ms = (time.perf_counter() - start) * 1000
    return _metrics_dict(y_true, np.asarray(scores, dtype=float), threshold=0.50, latency_ms=elapsed_ms)


def run_all_evaluations() -> dict[str, Any]:
    return {
        "url_phishing_model": evaluate_url_model(),
        "email_sms_nlp_model": evaluate_nlp_model(),
        "transaction_anomaly_models": evaluate_transaction_models(),
        "multimodal_risk_engine": evaluate_multimodal_scenarios(),
    }


if __name__ == "__main__":
    print(json.dumps(run_all_evaluations(), indent=2))
