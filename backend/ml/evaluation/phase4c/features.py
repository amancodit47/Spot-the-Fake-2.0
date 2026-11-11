"""Feature attribution and dataset-level diagnostics for offline reports."""

from __future__ import annotations

import numpy as np

from ml.inference.url_features import FEATURE_COLUMNS
from .metrics import roc_auc


def standardized_coefficient_ranking(weights) -> list[dict]:
    values = np.asarray(weights, dtype=np.float64)
    return [
        {"feature": FEATURE_COLUMNS[i], "standardized_coefficient": float(values[i]), "absolute_magnitude": float(abs(values[i]))}
        for i in np.argsort(-np.abs(values))
    ]


def per_example_contributions(features: dict, means, stds, weights, bias: float, limit: int = 10) -> dict:
    x = np.asarray([features[name] for name in FEATURE_COLUMNS], dtype=np.float64)
    means, stds, weights = map(lambda x: np.asarray(x, dtype=np.float64), (means, stds, weights))
    safe_std = np.where(stds == 0, 1.0, stds)
    standardized = (x - means) / safe_std
    terms = standardized * weights
    order = np.argsort(-np.abs(terms))
    return {
        "bias": float(bias), "logit": float(terms.sum() + bias),
        "top_contributions": [
            {"feature": FEATURE_COLUMNS[i], "value": float(x[i]), "z_score": float(standardized[i]), "contribution": float(terms[i])}
            for i in order[:limit]
        ],
    }


def feature_distribution_by_class(matrix, labels) -> dict:
    x, y = np.asarray(matrix, dtype=np.float64), np.asarray(labels, dtype=np.int8)
    if x.ndim != 2 or x.shape[1] != len(FEATURE_COLUMNS) or len(x) != len(y):
        raise ValueError("Feature matrix does not match the production feature schema.")
    output = {}
    for label, name in ((0, "legitimate"), (1, "phishing")):
        subset = x[y == label]
        output[name] = {
            feature: {
                "n": int(len(subset)), "mean": float(subset[:, i].mean()) if len(subset) else None,
                "median": float(np.median(subset[:, i])) if len(subset) else None,
                "std": float(subset[:, i].std()) if len(subset) else None,
            }
            for i, feature in enumerate(FEATURE_COLUMNS)
        }
    return output


def feature_correlation(matrix) -> dict:
    x = np.asarray(matrix, dtype=np.float64)
    if x.ndim != 2 or x.shape[1] != len(FEATURE_COLUMNS):
        raise ValueError("Feature matrix does not match the production feature schema.")
    if len(x) < 2:
        raise ValueError("At least two rows are required for a correlation matrix.")
    with np.errstate(invalid="ignore", divide="ignore"):
        corr = np.corrcoef(x, rowvar=False)
    return {
        FEATURE_COLUMNS[i]: {
            FEATURE_COLUMNS[j]: (float(corr[i, j]) if np.isfinite(corr[i, j]) else None)
            for j in range(len(FEATURE_COLUMNS))
        }
        for i in range(len(FEATURE_COLUMNS))
    }


def predict_matrix(matrix, weights, bias, means, stds):
    x = np.asarray(matrix, dtype=np.float64)
    safe_std = np.where(np.asarray(stds) == 0, 1.0, stds)
    logits = ((x - means) / safe_std) @ weights + bias
    return 1.0 / (1.0 + np.exp(-np.clip(logits, -50, 50)))


def permutation_roc_auc_drop(matrix, labels, weights, bias, means, stds, repeats=3, seed=42) -> list[dict]:
    x, y = np.asarray(matrix, dtype=np.float64), np.asarray(labels, dtype=np.int8)
    baseline = roc_auc(y, predict_matrix(x, weights, bias, means, stds))
    if baseline is None:
        return []
    rng = np.random.default_rng(seed)
    results = []
    for index, name in enumerate(FEATURE_COLUMNS):
        drops = []
        for _ in range(repeats):
            permuted = x.copy()
            permuted[:, index] = permuted[rng.permutation(len(permuted)), index]
            score = roc_auc(y, predict_matrix(permuted, weights, bias, means, stds))
            if score is not None:
                drops.append(float(baseline - score))
        results.append({"feature": name, "mean_roc_auc_drop": float(np.mean(drops)) if drops else None, "repeats": len(drops)})
    return sorted(results, key=lambda row: row["mean_roc_auc_drop"] if row["mean_roc_auc_drop"] is not None else -float("inf"), reverse=True)
