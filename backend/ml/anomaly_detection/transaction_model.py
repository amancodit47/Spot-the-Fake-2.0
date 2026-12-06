"""Synthetic financial transaction dataset generator + IsolationForest & RandomForest fraud anomaly models."""

from __future__ import annotations

import math
import threading
import time
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

FEATURE_NAMES = [
    "amount_log",
    "amount_ratio_to_avg",
    "tx_frequency_1h",
    "is_new_device",
    "geo_distance_km_scaled",
    "failed_auth_prior",
    "is_night_hour",
    "is_upi_channel",
]


def generate_synthetic_transactions(n_samples: int = 1200, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate deterministic anonymized synthetic banking/UPI transactions (normal=0, fraud=1)."""
    rng = np.random.default_rng(seed)
    n_fraud = max(1, int(n_samples * 0.14))
    n_legit = n_samples - n_fraud

    # Legitimate behavior
    legit_avg = rng.uniform(25.0, 600.0, size=n_legit)
    legit_amount = legit_avg * rng.uniform(0.3, 1.8, size=n_legit)
    legit_freq = rng.integers(1, 4, size=n_legit)
    legit_new_dev = (rng.random(n_legit) < 0.05).astype(float)
    legit_geo = rng.exponential(15.0, size=n_legit)
    legit_failed = (rng.random(n_legit) < 0.04).astype(float)
    legit_night = (rng.random(n_legit) < 0.12).astype(float)
    legit_upi = (rng.random(n_legit) < 0.45).astype(float)

    X_legit = np.column_stack([
        np.log1p(legit_amount),
        np.clip(legit_amount / np.maximum(legit_avg, 1.0), 0.0, 50.0),
        legit_freq,
        legit_new_dev,
        np.clip(legit_geo / 1000.0, 0.0, 20.0),
        legit_failed,
        legit_night,
        legit_upi,
    ])
    y_legit = np.zeros(n_legit, dtype=int)

    # Fraudulent / ATO / velocity spike behavior
    fraud_avg = rng.uniform(30.0, 450.0, size=n_fraud)
    fraud_amount = fraud_avg * rng.uniform(3.5, 18.0, size=n_fraud)
    fraud_freq = rng.integers(4, 18, size=n_fraud)
    fraud_new_dev = (rng.random(n_fraud) < 0.78).astype(float)
    fraud_geo = rng.uniform(250.0, 6000.0, size=n_fraud)
    fraud_failed = rng.integers(1, 6, size=n_fraud).astype(float)
    fraud_night = (rng.random(n_fraud) < 0.62).astype(float)
    fraud_upi = (rng.random(n_fraud) < 0.65).astype(float)

    X_fraud = np.column_stack([
        np.log1p(fraud_amount),
        np.clip(fraud_amount / np.maximum(fraud_avg, 1.0), 0.0, 50.0),
        fraud_freq,
        fraud_new_dev,
        np.clip(fraud_geo / 1000.0, 0.0, 20.0),
        fraud_failed,
        fraud_night,
        fraud_upi,
    ])
    y_fraud = np.ones(n_fraud, dtype=int)

    X = np.vstack([X_legit, X_fraud])
    y = np.concatenate([y_legit, y_fraud])
    perm = rng.permutation(len(y))
    return X[perm], y[perm]


def extract_transaction_features(tx: dict[str, Any]) -> list[float]:
    amount = max(0.0, float(tx.get("amount", 0.0)))
    avg_hist = max(1.0, float(tx.get("avg_historical_amount", 100.0)))
    ratio = min(50.0, amount / avg_hist)
    freq = float(tx.get("tx_frequency_1h", 1))
    new_dev = 1.0 if tx.get("is_new_device") else 0.0
    geo_scaled = min(20.0, max(0.0, float(tx.get("geo_distance_km", 0.0))) / 1000.0)
    failed_prior = float(tx.get("failed_auth_prior", 0))

    ts = str(tx.get("timestamp", ""))
    night_hour = 0.0
    if "T" in ts:
        try:
            hour = int(ts.split("T", 1)[1][:2])
            if hour < 5 or hour >= 23:
                night_hour = 1.0
        except ValueError:
            pass

    is_upi = 1.0 if str(tx.get("channel", "")).lower() == "upi" else 0.0
    return [
        math.log1p(amount),
        ratio,
        freq,
        new_dev,
        geo_scaled,
        failed_prior,
        night_hour,
        is_upi,
    ]


class TransactionAnomalyEngine:
    """Ensemble combining unsupervised IsolationForest and supervised RandomForest on synthetic data."""

    def __init__(self):
        self._lock = threading.Lock()
        self._iso: IsolationForest | None = None
        self._rf: RandomForestClassifier | None = None
        self.train_latency_ms: float = 0.0

    def _ensure_models(self) -> tuple[IsolationForest, RandomForestClassifier]:
        if self._iso is not None and self._rf is not None:
            return self._iso, self._rf
        with self._lock:
            if self._iso is not None and self._rf is not None:
                return self._iso, self._rf
            start = time.perf_counter()
            X, y = generate_synthetic_transactions(n_samples=1200, seed=42)
            X_legit = X[y == 0]
            iso = IsolationForest(contamination=0.08, random_state=42, n_estimators=100)
            iso.fit(X_legit)
            rf = RandomForestClassifier(n_estimators=120, max_depth=8, random_state=42)
            rf.fit(X, y)
            self._iso = iso
            self._rf = rf
            self.train_latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return iso, rf

    def score_batch(self, transactions: list[dict[str, Any]]) -> dict[str, Any]:
        if not transactions:
            return {"results": [], "max_anomaly_score": 0.0, "flagged_count": 0}

        iso, rf = self._ensure_models()
        matrix = np.asarray([extract_transaction_features(tx) for tx in transactions], dtype=np.float64)

        # IsolationForest decision_function: negative => more anomalous
        iso_raw = iso.decision_function(matrix)
        iso_anomaly = np.clip(0.5 - iso_raw * 1.5, 0.0, 1.0)
        rf_probs = rf.predict_proba(matrix)[:, 1]

        results = []
        flagged = 0
        for idx, tx in enumerate(transactions):
            combined = round(float(0.45 * iso_anomaly[idx] + 0.55 * rf_probs[idx]), 4)
            reasons = []
            ratio = matrix[idx, 1]
            if ratio >= 3.0:
                reasons.append(f"Transaction amount is {ratio:.1f}x historical average.")
            if matrix[idx, 2] >= 4:
                reasons.append(f"Elevated velocity ({int(matrix[idx, 2])} transactions in 1 hour).")
            if matrix[idx, 3] >= 1.0:
                reasons.append("Originated from a newly observed device.")
            if matrix[idx, 4] >= 0.25:
                reasons.append(f"Unusual geographical distance ({float(tx.get('geo_distance_km', 0)):.0f} km).")
            if matrix[idx, 5] >= 1:
                reasons.append(f"Preceded by {int(matrix[idx, 5])} failed authentication attempts.")
            if matrix[idx, 6] >= 1.0:
                reasons.append("Occurred during high-risk late-night window.")

            is_flagged = combined >= 0.55
            if is_flagged:
                flagged += 1

            results.append({
                "transaction_id": tx.get("transaction_id", f"tx-{idx + 1}"),
                "account_ref": tx.get("account_ref", "anonymized"),
                "anomaly_score": combined,
                "isolation_forest_score": round(float(iso_anomaly[idx]), 4),
                "random_forest_probability": round(float(rf_probs[idx]), 4),
                "flagged": is_flagged,
                "reasons": reasons or ["Within expected behavioral baseline."],
            })

        max_score = max((r["anomaly_score"] for r in results), default=0.0)
        return {
            "results": results,
            "max_anomaly_score": round(max_score, 4),
            "flagged_count": flagged,
            "total_analyzed": len(results),
            "model_info": "IsolationForest + RandomForest (synthetic PaySim-style baseline)",
        }


transaction_anomaly_engine = TransactionAnomalyEngine()
